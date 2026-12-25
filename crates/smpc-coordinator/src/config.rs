//! The configuration file: the signer nodes, and the clients with their permissions.

use serde::Deserialize;
use smpc_crypto::{Hash, encoding::valid_key_id, identity::IdentityPublic};
use smpc_proto::{
    HexArray,
    bundle::Bundle,
    client::Endpoint,
    driver::KEY_SESSION_LIMIT,
    tls::{Pins, TlsIdentity},
};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
};

/// 10 years. SQLite has signed integers, and the sum with the time of the clock must fit.
const MAX_TOKEN_LIFETIME: u64 = 3650 * 86400;

/// A relative path starts at the directory of the configuration file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub name: String,
    pub listen: String,
    pub data_dir: PathBuf,
    /// The largest number of open sessions of one client. REQ-SIGN-046
    #[serde(default = "default_sessions")]
    pub max_sessions: u32,
    /// The time limit of one creation or refresh. A signer node ends such a session after 60 seconds. REQ-DKG-036
    #[serde(default = "default_key_session")]
    pub key_session_seconds: u64,
    /// No policy of the signer nodes may permit a longer lifetime of an approval token. REQ-AUTH-036
    #[serde(default = "default_token_lifetime")]
    pub max_token_lifetime_seconds: u64,
    #[serde(rename = "signer", default)]
    signers: Vec<SignerFile>,
    #[serde(rename = "client", default)]
    clients: Vec<ClientFile>,
    #[serde(skip)]
    directory: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerFile {
    address: String,
    /// The bundle of the signer node.
    bundle: PathBuf,
    /// Replaces the fingerprint of the bundle. Two values permit a certificate rotation.
    fingerprints: Option<Vec<HexArray<64>>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientFile {
    name: String,
    fingerprints: Vec<HexArray<64>>,
    operations: Vec<Operation>,
    /// The permitted key groups, or `["*"]` for all of them.
    key_ids: Vec<String>,
}

/// What a client can do. REQ-AUTH-018
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Init,
    Sign,
    Refresh,
    Read,
    Audit,
}

/// The permissions of one pinned client.
#[derive(Debug)]
pub struct Client {
    operations: Vec<Operation>,
    /// `None` permits every key group.
    key_ids: Option<Vec<String>>,
}

impl Client {
    /// Tells if the client can do this at all, and for this key group if there is one.
    pub fn allows(&self, operation: Operation, key_id: Option<&str>) -> bool {
        let key = |key_id: &str| self.key_ids.as_ref().is_none_or(|list| list.iter().any(|id| id == key_id));
        self.operations.contains(&operation) && key_id.is_none_or(key)
    }
}

/// One signer node with its identity key and its pinned address.
#[derive(Clone)]
pub struct Signer {
    pub identity: IdentityPublic,
    pub endpoint: Endpoint,
}

const fn default_sessions() -> u32 {
    256
}

/// 30 days
const fn default_token_lifetime() -> u64 {
    30 * 86400
}

const fn default_key_session() -> u64 {
    KEY_SESSION_LIMIT.as_secs()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let place = |error: &dyn std::fmt::Display| format!("{}: {error}", path.display());
        let text = std::fs::read_to_string(path).map_err(|error| place(&error))?;
        let mut config: Self = toml::from_str(&text).map_err(|error| place(&error.message()))?;
        config.directory = path.parent().map(Path::to_path_buf).unwrap_or_default();
        config.data_dir = config.directory.join(&config.data_dir);
        if config.name.is_empty() || !(1..=4096).contains(&config.max_sessions) {
            return Err(place(&"the name is empty, or max_sessions is not from 1 to 4096"));
        }
        if !(1..=KEY_SESSION_LIMIT.as_secs()).contains(&config.key_session_seconds) {
            return Err(place(&"key_session_seconds is not from 1 to 60"));
        }
        if !(1..=MAX_TOKEN_LIFETIME).contains(&config.max_token_lifetime_seconds) {
            return Err(place(&"max_token_lifetime_seconds is not from 1 to 315360000"));
        }
        Ok(config)
    }

    /// The signer nodes by name.
    pub fn signers(&self, tls: &TlsIdentity) -> Result<BTreeMap<String, Signer>, String> {
        let mut signers = BTreeMap::new();
        for file in &self.signers {
            let path = self.directory.join(&file.bundle);
            let Bundle::Signer { name, ed25519, ml_dsa_65, tls_sha512 } = Bundle::load(&path)? else {
                return Err(format!("{}: this is not the bundle of a signer node", path.display()));
            };
            let wrong = |error| format!("{}: {error}", path.display());
            let identity = IdentityPublic::new(&ed25519.0, &ml_dsa_65.0).map_err(wrong)?;
            let pins: Vec<Hash> = file
                .fingerprints
                .as_ref()
                .map_or(vec![tls_sha512.0], |list| list.iter().map(|pin| pin.0).collect());
            let endpoint = Endpoint::new(&name, &file.address, pins, tls)?;
            if signers.insert(name.clone(), Signer { identity, endpoint }).is_some() {
                return Err(format!("two signer nodes have the name {name}"));
            }
        }
        if signers.is_empty() { Err("the configuration has no [[signer]]".into()) } else { Ok(signers) }
    }

    /// The clients by name, and the pins that give a certificate its name.
    pub fn clients(&self) -> Result<(HashMap<String, Client>, Pins), String> {
        let mut clients = HashMap::new();
        for file in &self.clients {
            let all = file.key_ids.iter().any(|id| id == "*");
            if file.key_ids.is_empty() || !all && file.key_ids.iter().any(|id| !valid_key_id(id)) {
                return Err(format!("{}: key_ids needs valid key IDs, or \"*\"", file.name));
            }
            let key_ids = (!all).then(|| file.key_ids.clone());
            let client = Client { operations: file.operations.clone(), key_ids };
            if file.name.is_empty() || clients.insert(file.name.clone(), client).is_some() {
                return Err(format!("two clients have the name {:?}, or it is empty", file.name));
            }
        }
        if clients.is_empty() {
            return Err("the configuration has no [[client]]".into());
        }
        let pins = self
            .clients
            .iter()
            .map(|file| (file.name.clone(), file.fingerprints.iter().map(|pin| pin.0).collect()));
        Ok((clients, Pins::new(pins)?))
    }
}
