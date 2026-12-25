//! The database: key group records, consumed tokens, released signatures, and the audit chain.
//! It contains no secret. REQ-ARCH-002, 016

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use smpc_crypto::{Hash, SessionId, token::Approval};
use smpc_proto::{
    ApiError, ErrorCode,
    audit::Head,
    driver::Store,
    log,
    wire::{EnvelopeWire, KeyRecord, SignatureRecord},
};
use std::{
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

const SCHEMA_VERSION: i64 = 1;
/// How long a used token stays known after its expiry. It covers a clock that moves back. REQ-AUTH-014
const TOKEN_MARGIN: u64 = 86400;
/// The number of audit records of one read. Between two reads SQLite can shorten its log file.
const AUDIT_BATCH: u64 = 1000;
const FILE_NAME: &str = "coordinator.db";

const SCHEMA: &str = "
CREATE TABLE key_groups(key_id TEXT PRIMARY KEY, suite_id TEXT NOT NULL, t INTEGER NOT NULL, signers TEXT NOT NULL,
    policy_hash BLOB NOT NULL, record TEXT, pending TEXT) STRICT;
CREATE TABLE tokens(key_id TEXT NOT NULL, iss TEXT NOT NULL, jti TEXT NOT NULL, exp INTEGER NOT NULL,
    session_id BLOB NOT NULL, PRIMARY KEY(key_id, iss, jti)) STRICT, WITHOUT ROWID;
CREATE INDEX tokens_by_exp ON tokens(exp);
CREATE TABLE signatures(session_id BLOB PRIMARY KEY, record TEXT NOT NULL, expires INTEGER NOT NULL) STRICT;
CREATE INDEX signatures_by_expiry ON signatures(expires);
CREATE TABLE open_sessions(session_id BLOB PRIMARY KEY, fields TEXT NOT NULL) STRICT;
CREATE TABLE audit(record_index INTEGER PRIMARY KEY, record TEXT NOT NULL, hash BLOB NOT NULL) STRICT;
CREATE TRIGGER audit_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit records never change'); END;
CREATE TRIGGER audit_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit records never change'); END;
";

/// The stored form of one key group.
#[derive(Clone, Debug)]
pub struct KeyRow {
    pub key_id: String,
    pub suite_id: String,
    pub t: u16,
    /// The names of the signer nodes in the order of their participant IDs. REQ-ARCH-011
    pub signers: Vec<String>,
    pub policy_hash: Hash,
    /// The newest record that all signer nodes proved. It is absent until the creation is complete.
    pub record: Option<KeyRecord>,
    /// True while a new generation waits for the commit step on some signer node.
    pub pending: bool,
}

pub struct Db {
    path: PathBuf,
    connection: Mutex<Connection>,
}

fn storage(error: impl std::fmt::Display) -> ApiError {
    log::message("storage_error", &error.to_string());
    ErrorCode::StorageSync.into()
}

fn open(path: &Path, flags: OpenFlags) -> Result<Connection, String> {
    let wrong = |error: rusqlite::Error| format!("{}: {error}", path.display());
    let db = Connection::open_with_flags(path, flags).map_err(wrong)?;
    db.busy_timeout(Duration::from_secs(5)).map_err(wrong)?;
    Ok(db)
}

/// Opens the database for changes, with settings that keep a commit after a loss of power.
fn connect(path: &Path, flags: OpenFlags) -> Result<Connection, String> {
    let wrong = |error: rusqlite::Error| format!("{}: {error}", path.display());
    let db = open(path, flags)?;
    db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;")
        .map_err(wrong)?;
    let journal: String = db.pragma_query_value(None, "journal_mode", |row| row.get(0)).map_err(wrong)?;
    let sync: i64 = db.pragma_query_value(None, "synchronous", |row| row.get(0)).map_err(wrong)?;
    let delete: i64 = db.pragma_query_value(None, "secure_delete", |row| row.get(0)).map_err(wrong)?;
    if (journal.as_str(), sync, delete) == ("wal", 2, 1) {
        Ok(db)
    } else {
        Err(format!("{}: SQLite did not accept the storage settings", path.display()))
    }
}

fn head(db: &Connection) -> rusqlite::Result<Head> {
    let sql = "SELECT record_index, hash FROM audit ORDER BY record_index DESC LIMIT 1";
    let row = db.query_row(sql, [], |row| Ok(Head { count: row.get(0)?, hash: row.get(1)? })).optional()?;
    Ok(row.unwrap_or_default())
}

fn append(tx: &Transaction<'_>, fields: Value) -> Result<(), ApiError> {
    let (text, next) = head(tx).map_err(storage)?.append(fields)?;
    let sql = "INSERT INTO audit(record_index, record, hash) VALUES (?1, ?2, ?3)";
    tx.execute(sql, params![next.count, text, next.hash]).map(drop).map_err(storage)
}

/// Completes the fields of an audit record. REQ-AUD-002
fn ended(mut fields: Value, outcome: &str, offenders: &[u16]) -> Value {
    if let Value::Object(map) = &mut fields {
        map.insert("outcome".into(), outcome.into());
        map.insert("offending_participants".into(), json!(offenders));
        map.insert("timestamp".into(), log::utc(log::now()).into());
    }
    fields
}

fn key_row(row: &Row<'_>) -> rusqlite::Result<KeyRow> {
    let json =
        |error| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error));
    let record: Option<String> = row.get("record")?;
    let signers: String = row.get("signers")?;
    Ok(KeyRow {
        key_id: row.get("key_id")?,
        suite_id: row.get("suite_id")?,
        t: row.get("t")?,
        signers: serde_json::from_str(&signers).map_err(json)?,
        policy_hash: row.get("policy_hash")?,
        record: record.map(|text| serde_json::from_str(&text)).transpose().map_err(json)?,
        pending: row.get::<_, Option<String>>("pending")?.is_some(),
    })
}

/// What a session leaves in the database besides its audit record.
pub enum Trace<'a> {
    Nothing,
    /// A signature, and the time when its last token expires.
    Signature(&'a SignatureRecord, u64),
    /// Tokens that every asked signer node refused before their use. REQ-AUTH-035
    Unused(&'a str, &'a [Approval]),
}

fn insert_key(db: &Connection, row: &KeyRow) -> Result<(), ApiError> {
    let signers = serde_json::to_string(&row.signers).map_err(storage)?;
    // A row without a record and without confirmations is the rest of an attempt that ended.
    let sql = "INSERT INTO key_groups(key_id, suite_id, t, signers, policy_hash) VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT DO UPDATE SET suite_id = ?2, t = ?3, signers = ?4, policy_hash = ?5
        WHERE record IS NULL AND pending IS NULL";
    let values = params![row.key_id, row.suite_id, row.t, signers, row.policy_hash];
    match db.execute(sql, values).map_err(storage)? {
        1 => Ok(()),
        _ => Err(ErrorCode::KeyExists.into()),
    }
}

fn insert_session(db: &Connection, session: &SessionId, fields: &Value) -> Result<(), ApiError> {
    let sql = "INSERT INTO open_sessions(session_id, fields) VALUES (?1, ?2)";
    db.execute(sql, params![session, fields.to_string()]).map(drop).map_err(storage)
}

/// The result of a check of the complete audit chain.
pub struct AuditCheck {
    pub head: Head,
    pub valid: bool,
}

impl Db {
    pub fn create(directory: &Path) -> Result<Self, String> {
        let path = directory.join(FILE_NAME);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        if path.exists() {
            return Err(format!("{}: the database already exists", path.display()));
        }
        let db = connect(&path, flags)?;
        db.execute_batch(&format!("BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"))
            .map_err(|error| error.to_string())?;
        Ok(Self { path, connection: Mutex::new(db) })
    }

    pub fn open(directory: &Path) -> Result<Self, String> {
        let path = directory.join(FILE_NAME);
        if !path.exists() {
            return Err(format!("{}: no database. Run `smpc-coordinator setup` first", path.display()));
        }
        let db = connect(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let version: i64 = db
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|error| error.to_string())?;
        if version != SCHEMA_VERSION {
            return Err(format!(
                "{}: storage format {version}, but this program supports {SCHEMA_VERSION}",
                path.display()
            ));
        }
        Ok(Self { path, connection: Mutex::new(db) })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A transaction that a panic stopped was rolled back, so the connection is still usable.
        self.connection.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn transaction<T>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let mut db = self.lock();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
        let result = work(&tx)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }

    /// Proves that the storage accepts a change. The value stays the same, but SQLite writes and syncs it.
    pub fn test_write(&self) -> Result<(), ApiError> {
        self.transaction(|tx| tx.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(storage))
    }

    pub fn key(&self, key_id: &str) -> Result<Option<KeyRow>, ApiError> {
        let sql = "SELECT * FROM key_groups WHERE key_id = ?1";
        self.lock().query_row(sql, [key_id], key_row).optional().map_err(storage)
    }

    pub fn keys(&self) -> Result<Vec<KeyRow>, ApiError> {
        let db = self.lock();
        let mut query = db.prepare("SELECT * FROM key_groups ORDER BY key_id").map_err(storage)?;
        query.query_map([], key_row).and_then(Iterator::collect).map_err(storage)
    }

    /// Reserves a `key_id` for an import. REQ-ARCH-012
    pub fn insert_key(&self, row: &KeyRow) -> Result<(), ApiError> {
        insert_key(&self.lock(), row)
    }

    /// Reserves a `key_id` and records that its creation starts, or does neither. The caller makes sure that no
    /// other creation of this key group runs. REQ-ARCH-012, 033
    pub fn start_create(&self, row: &KeyRow, session: &SessionId, fields: &Value) -> Result<(), ApiError> {
        self.transaction(|tx| {
            insert_key(tx, row)?;
            insert_session(tx, session, fields)
        })
    }

    /// Frees a `key_id` whose creation ended before any signer node could commit.
    pub fn remove_unused_key(&self, key_id: &str) -> Result<(), ApiError> {
        let sql = "DELETE FROM key_groups WHERE key_id = ?1 AND record IS NULL AND pending IS NULL";
        self.lock().execute(sql, [key_id]).map(drop).map_err(storage)
    }

    /// Stores a proved record. The generation is then complete.
    pub fn set_record(&self, record: &KeyRecord) -> Result<(), ApiError> {
        let text = serde_json::to_string(record).map_err(storage)?;
        let sql = "UPDATE key_groups SET record = ?2, pending = NULL WHERE key_id = ?1";
        match self.lock().execute(sql, params![record.key_id, text]).map_err(storage)? {
            1 => Ok(()),
            _ => Err(ErrorCode::KeyNotFound.into()),
        }
    }

    /// Tells if one of these tokens was consumed. REQ-AUTH-015
    pub fn is_consumed(&self, key_id: &str, approvals: &[Approval]) -> Result<bool, ApiError> {
        let db = self.lock();
        let sql = "SELECT EXISTS(SELECT 1 FROM tokens WHERE key_id = ?1 AND iss = ?2 AND jti = ?3)";
        for approval in approvals {
            if db
                .query_row(sql, params![key_id, approval.iss, approval.jti], |row| row.get(0))
                .map_err(storage)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Records that a refresh or purge request starts.
    pub fn start(&self, session: &SessionId, fields: &Value) -> Result<(), ApiError> {
        insert_session(&self.lock(), session, fields)
    }

    /// Consumes the tokens of a signing session before Round 2. REQ-AUTH-014
    pub fn consume(
        &self,
        key_id: &str,
        approvals: &[Approval],
        session: &SessionId,
        fields: &Value,
    ) -> Result<(), ApiError> {
        self.transaction(|tx| {
            let sql = "INSERT INTO tokens(key_id, iss, jti, exp, session_id) VALUES (?1, ?2, ?3, ?4, ?5)
                ON CONFLICT DO NOTHING";
            for approval in approvals {
                let values = params![key_id, approval.iss, approval.jti, approval.exp, session];
                if tx.execute(sql, values).map_err(storage)? != 1 {
                    return Err(ErrorCode::TokenReplayed.into());
                }
            }
            insert_session(tx, session, fields)
        })
    }

    /// Writes the audit record of a session, and what else it leaves, in one transaction.
    /// REQ-AUD-001, REQ-SIGN-038, REQ-AUTH-035
    pub fn finish(
        &self,
        session: &SessionId,
        fields: Value,
        error: Option<&ApiError>,
        trace: &Trace<'_>,
    ) -> Result<(), ApiError> {
        let (outcome, offenders) = match error {
            None => ("COMPLETED", vec![]),
            Some(error) => match (error.offending_participant, error.disputed_participants.as_slice()) {
                (Some(cheater), _) => ("CHEATER_DETECTED", vec![cheater]),
                (None, []) => (error.code.name(), vec![]),
                (None, disputed) => ("DISPUTED", disputed.to_vec()),
            },
        };
        self.transaction(|tx| {
            tx.execute("DELETE FROM open_sessions WHERE session_id = ?1", [session]).map_err(storage)?;
            match trace {
                Trace::Nothing => {}
                Trace::Signature(record, expires) => {
                    let text = serde_json::to_string(record).map_err(storage)?;
                    let sql = "INSERT INTO signatures(session_id, record, expires) VALUES (?1, ?2, ?3)";
                    tx.execute(sql, params![session, text, expires]).map_err(storage)?;
                }
                Trace::Unused(key_id, approvals) => {
                    let sql =
                        "DELETE FROM tokens WHERE key_id = ?1 AND iss = ?2 AND jti = ?3 AND session_id = ?4";
                    for approval in *approvals {
                        tx.execute(sql, params![key_id, approval.iss, approval.jti, session])
                            .map_err(storage)?;
                    }
                }
            }
            append(tx, ended(fields, outcome, &offenders))
        })
    }

    /// Finishes what a crash interrupted: each open session gets its audit record, and a `key_id` that no
    /// signer node could commit is free again.
    pub fn recover(&self) -> Result<(), ApiError> {
        self.transaction(|tx| {
            let mut query = tx.prepare("SELECT fields FROM open_sessions ORDER BY rowid").map_err(storage)?;
            let open: Vec<String> =
                query.query_map([], |row| row.get(0)).and_then(Iterator::collect).map_err(storage)?;
            for fields in open {
                let fields = serde_json::from_str(&fields).map_err(storage)?;
                append(tx, ended(fields, "INTERRUPTED", &[]))?;
            }
            tx.execute("DELETE FROM open_sessions", []).map_err(storage)?;
            let sql = "DELETE FROM key_groups WHERE record IS NULL AND pending IS NULL";
            tx.execute(sql, []).map(drop).map_err(storage)
        })
    }

    /// Returns the stored result of the session that consumed this token. REQ-SIGN-039
    pub fn signature(&self, key_id: &str, iss: &str, jti: &str) -> Result<Option<String>, ApiError> {
        let sql = "SELECT record FROM signatures JOIN tokens USING(session_id)
            WHERE key_id = ?1 AND iss = ?2 AND jti = ?3";
        self.lock().query_row(sql, [key_id, iss, jti], |row| row.get(0)).optional().map_err(storage)
    }

    /// Deletes each signature after the last token of its session expired, and each token one day after its expiry.
    /// REQ-SIGN-038, REQ-AUTH-014
    pub fn expire(&self, now: u64) -> Result<(), ApiError> {
        self.transaction(|tx| {
            tx.execute("DELETE FROM signatures WHERE expires <= ?1", [now]).map_err(storage)?;
            // A token stays while the signature of its session does, because the lookup needs it.
            let sql = "DELETE FROM tokens WHERE exp <= ?1
                AND NOT EXISTS (SELECT 1 FROM signatures WHERE signatures.session_id = tokens.session_id)";
            tx.execute(sql, [now.saturating_sub(TOKEN_MARGIN)]).map(drop).map_err(storage)
        })
    }

    /// Reads the audit records that exist now, in order, until `visit` returns false. It uses its own connection
    /// and reads in parts, so that sessions do not wait and the log file of SQLite does not grow. REQ-AUD-012
    pub fn each_audit_record(&self, mut visit: impl FnMut(&str, &Hash) -> bool) -> Result<(), String> {
        let db = open(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let wrong = |error: rusqlite::Error| error.to_string();
        let last = head(&db).map_err(wrong)?.count;
        let sql =
            "SELECT record_index, record, hash FROM audit WHERE record_index > ?1 AND record_index <= ?2
            ORDER BY record_index LIMIT ?3";
        let mut query = db.prepare(sql).map_err(wrong)?;
        let mut done = 0;
        while done < last {
            let before = done;
            let mut rows = query.query([done, last, AUDIT_BATCH]).map_err(wrong)?;
            while let Some(row) = rows.next().map_err(wrong)? {
                done = row.get(0).map_err(wrong)?;
                let (record, hash): (String, Hash) = (row.get(1).map_err(wrong)?, row.get(2).map_err(wrong)?);
                if !visit(&record, &hash) {
                    return Ok(());
                }
            }
            if done == before {
                break;
            }
        }
        Ok(())
    }

    /// Calculates the complete audit chain again.
    pub fn check_audit(&self) -> Result<AuditCheck, String> {
        let mut check = AuditCheck { head: Head::default(), valid: true };
        self.each_audit_record(|record, hash| {
            match check.head.follow(record).filter(|next| next.hash == *hash) {
                Some(next) => check.head = next,
                None => check.valid = false,
            }
            check.valid
        })?;
        Ok(check)
    }
}

/// REQ-REFR-014: the confirmations are on the disk before any signer node receives them.
impl Store for Db {
    fn save(&self, key_id: &str, confirmations: &[EnvelopeWire]) -> Result<(), ApiError> {
        let text = serde_json::to_string(confirmations).map_err(storage)?;
        let sql = "UPDATE key_groups SET pending = ?2 WHERE key_id = ?1";
        match self.lock().execute(sql, params![key_id, text]).map_err(storage)? {
            1 => Ok(()),
            _ => Err(ErrorCode::KeyNotFound.into()),
        }
    }
}
