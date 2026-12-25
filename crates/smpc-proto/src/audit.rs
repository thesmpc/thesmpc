//! The hash chain of audit records. The signer node and the coordinator write the same form.
//! REQ-AUD-003, 008

use crate::{ApiError, ErrorCode, HexArray};
use serde::Deserialize;
use serde_json::{Value, json};
use smpc_crypto::{Hash, encoding::to_hex, json as strict, sha512};

/// The number of records of a chain, and the hash of the newest one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub count: u64,
    pub hash: Hash,
}

impl Default for Head {
    fn default() -> Self {
        Self { count: 0, hash: [0; 64] }
    }
}

#[derive(Deserialize)]
struct Link {
    record_index: u64,
    prev_sha512: HexArray<64>,
}

impl Head {
    /// Adds the position in the chain to `fields`, and returns the canonical text with the new head.
    ///
    /// `fields` must be a JSON object with ASCII member names and without fractions. `serde_json` writes the
    /// members in ascending order, without spaces, and with the escape sequences of RFC 8785, so the bytes are
    /// the canonical form.
    pub fn append(&self, mut fields: Value) -> Result<(String, Self), ApiError> {
        let count = self.count + 1;
        let Value::Object(map) = &mut fields else { return Err(ErrorCode::Internal.into()) };
        map.insert("record_index".into(), json!(count));
        map.insert("prev_sha512".into(), json!(to_hex(&self.hash)));
        let text = serde_json::to_string(&fields).map_err(|_| ErrorCode::Internal)?;
        let hash = sha512(text.as_bytes());
        Ok((text, Self { count, hash }))
    }

    /// Returns the next head if this stored record continues the chain.
    #[must_use]
    pub fn follow(&self, text: &str) -> Option<Self> {
        let link: Link = serde_json::from_value(strict::parse(text.as_bytes()).ok()?).ok()?;
        let next = link.record_index == self.count + 1 && link.prev_sha512.0 == self.hash;
        next.then(|| Self { count: link.record_index, hash: sha512(text.as_bytes()) })
    }
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
