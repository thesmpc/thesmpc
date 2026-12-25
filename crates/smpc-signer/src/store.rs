//! Local storage: one SQLite file. Every secret column is encrypted under the storage master key.
//! REQ-SEC-005, 007, 014, 028, 029

use crate::storage;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
use secrecy::SecretSlice;
use smpc_crypto::{
    CryptoError, Hash, Secret32, SessionId, Suite, aead,
    encoding::Writer,
    envelope::{Envelope, Kind},
    group::GroupPublic,
    kdf::SALT_LEN,
};
use smpc_proto::{
    ApiError, ErrorCode, Hex,
    generation::{Generation, Generations, State},
    wire::{self, EnvelopeWire},
};
use std::{collections::BTreeMap, ops::Deref, path::Path, time::Duration};

/// The newest storage format that this program can read.
pub const SCHEMA_VERSION: i64 = 1;
pub const FILE_NAME: &str = "signer.db";

const SCHEMA: &str = "
CREATE TABLE meta(name TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE key_groups(key_id TEXT PRIMARY KEY, suite_id TEXT NOT NULL, t INTEGER NOT NULL, n INTEGER NOT NULL,
    participant INTEGER NOT NULL, policy_hash BLOB NOT NULL, pq_key BLOB, receipt TEXT) STRICT;
CREATE TABLE generations(key_id TEXT NOT NULL, id BLOB NOT NULL, base BLOB NOT NULL, session_id BLOB NOT NULL,
    epoch INTEGER NOT NULL, state INTEGER NOT NULL, backed_up INTEGER NOT NULL, group_key BLOB NOT NULL,
    verifying_shares TEXT NOT NULL, share BLOB, PRIMARY KEY(key_id, id)) STRICT;
CREATE TABLE records(key_id TEXT NOT NULL, id BLOB NOT NULL, kind TEXT NOT NULL, sender INTEGER NOT NULL,
    envelope TEXT NOT NULL, PRIMARY KEY(key_id, id, kind, sender)) STRICT;
CREATE TABLE key_sessions(session_id BLOB PRIMARY KEY, key_id TEXT NOT NULL, generation BLOB) STRICT;
CREATE TABLE sign_sessions(session_id BLOB PRIMARY KEY, key_id TEXT NOT NULL, generation BLOB NOT NULL,
    state TEXT NOT NULL, expires INTEGER NOT NULL) STRICT;
CREATE TABLE tokens(iss TEXT NOT NULL, jti TEXT NOT NULL, exp INTEGER NOT NULL, PRIMARY KEY(iss, jti))
    STRICT, WITHOUT ROWID;
CREATE TABLE rate(key_id TEXT NOT NULL, at INTEGER NOT NULL) STRICT;
CREATE INDEX rate_by_key ON rate(key_id, at);
CREATE TABLE audit(record_index INTEGER PRIMARY KEY, record TEXT NOT NULL, hash BLOB NOT NULL) STRICT;
";

/// The kinds of secret records. Each one is part of the associated data of its ciphertext.
pub mod secret {
    pub const CHECK: &str = "check";
    pub const IDENTITY: &str = "identity";
    pub const TLS_KEY: &str = "tls-key";
    pub const NEXT_TLS_KEY: &str = "next-tls-key";
    pub const SHARE: &str = "share";
    pub const PQ_KEY: &str = "pq-key";
}

const NO_GENERATION: Hash = [0; 64];

/// An open storage file and the key for its secrets.
pub struct Store {
    pub(crate) db: Connection,
    pub(crate) vault: Vault,
}

/// Encrypts and decrypts secret columns.
pub struct Vault(Secret32);

impl Vault {
    fn associated(kind: &str, key_id: &str, generation: &Hash) -> Vec<u8> {
        Writer::new(b"THESMPC-v1.1-storage")
            .lp(kind.as_bytes())
            .lp(key_id.as_bytes())
            .raw(generation)
            .finish()
    }

    pub fn seal(
        &self,
        kind: &str,
        key_id: &str,
        generation: &Hash,
        plain: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aead::seal(&self.0, &Self::associated(kind, key_id, generation), plain)
    }

    pub fn open(
        &self,
        kind: &str,
        key_id: &str,
        generation: &Hash,
        sealed: &[u8],
    ) -> Result<SecretSlice<u8>, CryptoError> {
        aead::open(&self.0, &Self::associated(kind, key_id, generation), sealed)
    }
}

/// The fixed data of one key group.
#[derive(Clone, Debug)]
pub struct KeyGroup {
    pub key_id: String,
    pub suite: Suite,
    pub t: u16,
    pub n: u16,
    pub participant: u16,
    pub policy_hash: Hash,
}

/// The public data of one stored generation.
#[derive(Clone, Debug)]
pub struct GenerationData {
    pub id: Hash,
    pub base: Hash,
    pub session: SessionId,
    pub epoch: u64,
    pub group_key: Vec<u8>,
    pub verifying_shares: String,
}

impl GenerationData {
    pub fn shares(&self) -> Result<BTreeMap<u16, Hex>, ApiError> {
        serde_json::from_str(&self.verifying_shares).map_err(crate::internal)
    }

    pub fn public(&self, group: &KeyGroup) -> Result<GroupPublic, ApiError> {
        wire::public_data(group.suite, (group.t, group.n), &Hex(self.group_key.clone()), &self.shares()?)
            .map_err(crate::internal)
    }
}

/// Opens a file and applies the settings. Every program that touches the storage uses this function.
fn connect(path: &Path, flags: OpenFlags) -> Result<Connection, String> {
    let wrong = |error: rusqlite::Error| format!("{}: {error}", path.display());
    let db = Connection::open_with_flags(path, flags).map_err(wrong)?;
    db.busy_timeout(Duration::from_secs(5)).map_err(wrong)?;
    db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;")
        .map_err(wrong)?;
    let text: String = db.pragma_query_value(None, "journal_mode", |row| row.get(0)).map_err(wrong)?;
    let sync: i64 = db.pragma_query_value(None, "synchronous", |row| row.get(0)).map_err(wrong)?;
    let delete: i64 = db.pragma_query_value(None, "secure_delete", |row| row.get(0)).map_err(wrong)?;
    if (text.as_str(), sync, delete) != ("wal", 2, 1) {
        return Err(format!("{}: SQLite did not accept the storage settings", path.display()));
    }
    Ok(db)
}

/// Reads the salt of the passphrase, if the storage was created with one.
pub fn read_salt(directory: &Path) -> Result<Option<[u8; SALT_LEN]>, String> {
    let path = directory.join(FILE_NAME);
    if !path.exists() {
        return Err(format!("{}: no signer storage. Run `smpc-signer setup` first", path.display()));
    }
    let db = connect(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    check_version(&db, &path)?;
    get_meta(&db, "salt")
        .map_err(|error| error.to_string())?
        .map(|salt| salt.try_into().map_err(|_| "the storage has an invalid salt".to_owned()))
        .transpose()
}

/// Opens the storage without its key, for commands that need no secret.
pub fn peek(directory: &Path) -> Result<Connection, String> {
    let path = directory.join(FILE_NAME);
    if !path.exists() {
        return Err(format!("{}: no signer storage", path.display()));
    }
    let db = connect(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    check_version(&db, &path)?;
    Ok(db)
}

/// REQ-SEC-028: a program never changes a format that it does not know.
fn check_version(db: &Connection, path: &Path) -> Result<(), String> {
    let version: i64 =
        db.pragma_query_value(None, "user_version", |row| row.get(0)).map_err(|error| error.to_string())?;
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    Err(format!("{}: storage format {version}, but this program supports {SCHEMA_VERSION}", path.display()))
}

pub(crate) fn get_meta(db: &Connection, name: &str) -> rusqlite::Result<Option<Vec<u8>>> {
    db.query_row("SELECT value FROM meta WHERE name = ?1", [name], |row| row.get(0)).optional()
}

pub(crate) fn set_meta(db: &Connection, name: &str, value: &[u8]) -> rusqlite::Result<()> {
    db.execute("INSERT OR REPLACE INTO meta(name, value) VALUES (?1, ?2)", params![name, value]).map(drop)
}

impl Store {
    /// Creates a new storage file. An existing one is an error. REQ-BKP-006
    ///
    /// `fill` writes the first content. The file gets its final name only after everything is on the disk.
    pub fn create(
        directory: &Path,
        master: Secret32,
        salt: Option<&[u8; SALT_LEN]>,
        fill: impl FnOnce(&Transaction<'_>, &Vault) -> Result<(), String>,
    ) -> Result<(), String> {
        let path = directory.join(FILE_NAME);
        if path.exists() {
            return Err(format!("{}: the storage already exists", path.display()));
        }
        let wrong = |error: std::io::Error| format!("{}: {error}", directory.display());
        let temporary = directory.join(format!("{FILE_NAME}.new"));
        for suffix in ["", "-wal", "-shm"] {
            let old = directory.join(format!("{FILE_NAME}.new{suffix}"));
            if old.exists() {
                std::fs::remove_file(old).map_err(wrong)?;
            }
        }
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .map_err(wrong)?;
        }
        let mut db = connect(&temporary, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let vault = Vault(master);
        let sql = |error: rusqlite::Error| format!("{}: {error}", temporary.display());
        let tx = db.transaction().map_err(sql)?;
        tx.execute_batch(SCHEMA).map_err(sql)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(sql)?;
        if let Some(salt) = salt {
            set_meta(&tx, "salt", salt).map_err(sql)?;
        }
        put_secret(&tx, &vault, secret::CHECK, b"THESMPC")?;
        fill(&tx, &vault)?;
        tx.commit().map_err(sql)?;
        db.pragma_update_and_check(None, "wal_checkpoint", "TRUNCATE", |_| Ok(())).map_err(sql)?;
        db.close().map_err(|(_, error)| sql(error))?;
        std::fs::rename(&temporary, &path).map_err(wrong)?;
        std::fs::File::open(directory).and_then(|directory| directory.sync_all()).map_err(wrong)
    }

    /// Opens the storage and proves that the master key is right.
    pub fn open(directory: &Path, master: Secret32) -> Result<Self, String> {
        let path = directory.join(FILE_NAME);
        let db = connect(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        check_version(&db, &path)?;
        let store = Self { db, vault: Vault(master) };
        store.secret(secret::CHECK).map_err(|_| "the storage master key is wrong".to_owned())?;
        Ok(store)
    }

    /// Reads one secret of the node itself.
    pub fn secret(&self, kind: &str) -> Result<SecretSlice<u8>, String> {
        get_secret(&self.db, &self.vault, kind)
    }

    pub fn meta(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        get_meta(&self.db, name).map_err(|error| error.to_string())
    }

    /// Starts a transaction that holds the write lock from its first statement.
    pub(crate) fn begin(&mut self) -> Result<Tx<'_>, ApiError> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
        Ok(Tx { tx, vault: &self.vault })
    }

    /// Proves that the storage accepts a change. The value stays the same, but SQLite writes and syncs it.
    pub(crate) fn test_write(&mut self) -> Result<(), ApiError> {
        let tx = self.begin()?;
        tx.db().pragma_update(None, "user_version", SCHEMA_VERSION).map_err(storage)?;
        tx.commit()
    }

    /// Moves the content of the WAL file to the main file and empties it. REQ-SEC-029
    pub(crate) fn truncate_log(&self) -> Result<(), ApiError> {
        let busy = self.db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get::<_, i64>(0));
        if busy.map_err(storage)? == 0 { Ok(()) } else { Err(ErrorCode::StorageSync.into()) }
    }
}

/// Writes one secret of the node itself.
pub(crate) fn get_secret(db: &Connection, vault: &Vault, kind: &str) -> Result<SecretSlice<u8>, String> {
    let sealed = get_meta(db, kind).map_err(|error| error.to_string())?;
    let sealed = sealed.ok_or_else(|| format!("the storage has no {kind}"))?;
    vault.open(kind, "", &NO_GENERATION, &sealed).map_err(|error| error.to_string())
}

pub(crate) fn put_secret(db: &Connection, vault: &Vault, kind: &str, plain: &[u8]) -> Result<(), String> {
    let sealed = vault.seal(kind, "", &NO_GENERATION, plain).map_err(|error| error.to_string())?;
    set_meta(db, kind, &sealed).map_err(|error| error.to_string())
}

/// One write transaction. Its changes exist only after [`Tx::commit`].
pub(crate) type Tx<'a> = View<'a, Transaction<'a>>;

/// The tables of an open transaction, owned or borrowed.
pub(crate) struct View<'a, T> {
    pub tx: T,
    pub vault: &'a Vault,
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Confirmation => "confirmation",
        Kind::Activation => "activation",
        _ => "other",
    }
}

impl Tx<'_> {
    pub fn commit(self) -> Result<(), ApiError> {
        self.tx.commit().map_err(storage)
    }
}

impl<T: Deref<Target = Connection>> View<'_, T> {
    pub fn db(&self) -> &Connection {
        &self.tx
    }

    pub fn key_ids(&self) -> Result<Vec<String>, ApiError> {
        let mut query =
            self.db().prepare_cached("SELECT key_id FROM key_groups ORDER BY key_id").map_err(storage)?;
        let rows = query.query_map([], |row| row.get(0)).map_err(storage)?;
        rows.collect::<Result<_, _>>().map_err(storage)
    }

    pub fn group(&self, key_id: &str) -> Result<Option<KeyGroup>, ApiError> {
        let sql = "SELECT suite_id, t, n, participant, policy_hash FROM key_groups WHERE key_id = ?1";
        let row = self.db().query_row(sql, [key_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?))
        });
        let Some((suite, t, n, participant, policy_hash)) = row.optional().map_err(storage)? else {
            return Ok(None);
        };
        let suite = suite.parse().map_err(crate::internal)?;
        Ok(Some(KeyGroup { key_id: key_id.to_owned(), suite, t, n, participant, policy_hash }))
    }

    pub fn put_group(&self, group: &KeyGroup, pq_seed: Option<&[u8]>) -> Result<(), ApiError> {
        let pq_key = pq_seed.map(|seed| self.vault.seal(secret::PQ_KEY, &group.key_id, &NO_GENERATION, seed));
        let pq_key = pq_key.transpose().map_err(crate::internal)?;
        let sql =
            "INSERT OR REPLACE INTO key_groups(key_id, suite_id, t, n, participant, policy_hash, pq_key)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
        let row = params![
            group.key_id,
            group.suite.id(),
            group.t,
            group.n,
            group.participant,
            group.policy_hash,
            pq_key
        ];
        self.db().execute(sql, row).map(drop).map_err(storage)
    }

    pub fn pq_seed(&self, key_id: &str) -> Result<SecretSlice<u8>, ApiError> {
        let sql = "SELECT pq_key FROM key_groups WHERE key_id = ?1";
        let sealed: Vec<u8> = self.db().query_row(sql, [key_id], |row| row.get(0)).map_err(storage)?;
        self.vault.open(secret::PQ_KEY, key_id, &NO_GENERATION, &sealed).map_err(crate::internal)
    }

    pub fn generations(&self, key_id: &str) -> Result<Generations, ApiError> {
        let sql = "SELECT id, epoch, state, backed_up FROM generations WHERE key_id = ?1 ORDER BY epoch, id";
        let mut query = self.db().prepare_cached(sql).map_err(storage)?;
        let rows = query
            .query_map([key_id], |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, u8>(2)?, row.get(3)?)));
        let mut list = Vec::new();
        for row in rows.map_err(storage)? {
            let (id, epoch, state, backed_up) = row.map_err(storage)?;
            let state = State::from_number(state).ok_or(ErrorCode::Internal)?;
            list.push(Generation { id, epoch, state, backed_up });
        }
        Ok(Generations::new(list))
    }

    /// Writes the states back and deletes each generation that the rules removed.
    pub fn update_generations(&self, key_id: &str, new: &Generations) -> Result<(), ApiError> {
        for old in self.generations(key_id)?.list() {
            match new.get(old.id) {
                Some(new) => {
                    let sql =
                        "UPDATE generations SET state = ?3, backed_up = ?4 WHERE key_id = ?1 AND id = ?2";
                    self.db()
                        .execute(sql, params![key_id, new.id, new.state.number(), new.backed_up])
                        .map_err(storage)?;
                }
                None => {
                    for table in ["generations", "records"] {
                        let sql = format!("DELETE FROM {table} WHERE key_id = ?1 AND id = ?2");
                        self.db().execute(&sql, params![key_id, old.id]).map_err(storage)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Adds one generation. `share` is absent for the PQ-only suite.
    pub fn put_generation(
        &self,
        key_id: &str,
        data: &GenerationData,
        state: State,
        backed_up: bool,
        share: Option<&[u8]>,
    ) -> Result<(), ApiError> {
        let share = share.map(|share| self.vault.seal(secret::SHARE, key_id, &data.id, share));
        let share = share.transpose().map_err(crate::internal)?;
        let sql = "INSERT INTO generations(key_id, id, base, session_id, epoch, state, backed_up, group_key,
            verifying_shares, share) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";
        let row = params![
            key_id,
            data.id,
            data.base,
            data.session,
            data.epoch,
            state.number(),
            backed_up,
            data.group_key,
            data.verifying_shares,
            share
        ];
        self.db().execute(sql, row).map(drop).map_err(storage)
    }

    pub fn generation(&self, key_id: &str, id: &Hash) -> Result<GenerationData, ApiError> {
        let sql = "SELECT base, session_id, epoch, group_key, verifying_shares FROM generations
            WHERE key_id = ?1 AND id = ?2";
        let row = self.db().query_row(sql, params![key_id, id], |row| {
            Ok(GenerationData {
                id: *id,
                base: row.get(0)?,
                session: row.get(1)?,
                epoch: row.get(2)?,
                group_key: row.get(3)?,
                verifying_shares: row.get(4)?,
            })
        });
        row.map_err(storage)
    }

    pub fn share(&self, key_id: &str, id: &Hash) -> Result<SecretSlice<u8>, ApiError> {
        let sql = "SELECT share FROM generations WHERE key_id = ?1 AND id = ?2";
        let sealed: Vec<u8> =
            self.db().query_row(sql, params![key_id, id], |row| row.get(0)).map_err(storage)?;
        self.vault.open(secret::SHARE, key_id, id, &sealed).map_err(crate::internal)
    }

    pub fn put_records(&self, key_id: &str, id: &Hash, list: &[Envelope]) -> Result<(), ApiError> {
        for envelope in list {
            let text = serde_json::to_string(&EnvelopeWire::from(envelope)).map_err(crate::internal)?;
            let sql = "INSERT OR REPLACE INTO records(key_id, id, kind, sender, envelope) VALUES (?1, ?2, ?3, ?4, ?5)";
            let row = params![key_id, id, kind_name(envelope.header.kind), envelope.header.sender, text];
            self.db().execute(sql, row).map_err(storage)?;
        }
        Ok(())
    }

    /// Returns the stored statements about a generation in the order of their senders. REQ-REFR-027
    pub fn records(&self, key_id: &str, id: &Hash, kind: Kind) -> Result<Vec<EnvelopeWire>, ApiError> {
        let sql = "SELECT envelope FROM records WHERE key_id = ?1 AND id = ?2 AND kind = ?3 ORDER BY sender";
        let mut query = self.db().prepare_cached(sql).map_err(storage)?;
        let rows = query.query_map(params![key_id, id, kind_name(kind)], |row| row.get::<_, String>(0));
        rows.map_err(storage)?
            .map(|text| serde_json::from_str(&text.map_err(storage)?).map_err(crate::internal))
            .collect()
    }

    /// Returns the statement that this node itself signed.
    pub fn own_record(
        &self,
        group: &KeyGroup,
        id: &Hash,
        kind: Kind,
    ) -> Result<Option<EnvelopeWire>, ApiError> {
        let sql = "SELECT envelope FROM records WHERE key_id = ?1 AND id = ?2 AND kind = ?3 AND sender = ?4";
        let row = params![group.key_id, id, kind_name(kind), group.participant];
        let text: Option<String> =
            self.db().query_row(sql, row, |row| row.get(0)).optional().map_err(storage)?;
        text.map(|text| serde_json::from_str(&text).map_err(crate::internal)).transpose()
    }

    pub fn receipt(&self, key_id: &str) -> Result<Option<EnvelopeWire>, ApiError> {
        let sql = "SELECT receipt FROM key_groups WHERE key_id = ?1";
        let text: Option<String> = self.db().query_row(sql, [key_id], |row| row.get(0)).map_err(storage)?;
        text.map(|text| serde_json::from_str(&text).map_err(crate::internal)).transpose()
    }

    pub fn put_receipt(&self, key_id: &str, receipt: &Envelope) -> Result<(), ApiError> {
        let text = serde_json::to_string(&EnvelopeWire::from(receipt)).map_err(crate::internal)?;
        let sql = "UPDATE key_groups SET receipt = ?2 WHERE key_id = ?1";
        self.db().execute(sql, params![key_id, text]).map(drop).map_err(storage)
    }
}
