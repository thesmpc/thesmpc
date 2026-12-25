//! The public bundle that each component writes at setup. Operators exchange these files by hand. REQ-ARCH-030

use crate::{Hex, HexArray};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Bundle {
    Signer { name: String, ed25519: HexArray<32>, ml_dsa_65: Hex, tls_sha512: HexArray<64> },
    Coordinator { name: String, tls_sha512: HexArray<64> },
    Client { name: String, tls_sha512: HexArray<64> },
    Approver { iss: String, alg: String, public_key: Hex },
}

impl Bundle {
    /// Returns the JSON text of the bundle with a final newline.
    #[must_use]
    pub fn to_text(&self) -> String {
        serde_json::to_string_pretty(self).map(|text| text + "\n").unwrap_or_default()
    }

    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        crate::wire::parse(&text).map_err(|_| format!("{}: this is not a THESMPC bundle", path.display()))
    }
}
