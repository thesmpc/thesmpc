//! The local audit chain. REQ-AUD-009, 010

use super::Node;
use crate::{Hook, internal, storage, store::Tx};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use smpc_crypto::envelope::{ALL, AuditHeadBody, Envelope, Header, Kind, NO_BASE};
use smpc_proto::{ApiError, audit::Head, wire::AuditHeadResponse};

/// Returns the end of the stored chain.
pub(crate) fn head(db: &Connection) -> rusqlite::Result<Head> {
    let sql = "SELECT record_index, hash FROM audit ORDER BY record_index DESC LIMIT 1";
    let row = db.query_row(sql, [], |row| Ok(Head { count: row.get(0)?, hash: row.get(1)? })).optional()?;
    Ok(row.unwrap_or_default())
}

/// Appends one record in the open transaction.
pub(super) fn append(tx: &Tx<'_>, fields: Value) -> Result<(), ApiError> {
    let (text, next) = head(&tx.tx).map_err(storage)?.append(fields)?;
    let sql = "INSERT INTO audit(record_index, record, hash) VALUES (?1, ?2, ?3)";
    tx.tx.execute(sql, params![next.count, text, next.hash]).map(drop).map_err(storage)
}

impl<H: Hook> Node<H> {
    /// Signs the nonce of the caller, the number of records, and the newest hash.
    pub fn audit_head(&self, nonce: [u8; 32]) -> Result<AuditHeadResponse, ApiError> {
        let end = head(&self.store.db).map_err(storage)?;
        let header = Header {
            kind: Kind::AuditHead,
            session: [0; 32],
            key_id: String::new(),
            suite: None,
            policy_hash: [0; 64],
            sender: 0,
            receiver: ALL,
            base: NO_BASE,
        };
        let body = AuditHeadBody { nonce, count: end.count, head: end.hash }.encode();
        let envelope = Envelope::sign(header, body, &self.identity).map_err(internal)?;
        Ok(AuditHeadResponse { head: (&envelope).into() })
    }
}
