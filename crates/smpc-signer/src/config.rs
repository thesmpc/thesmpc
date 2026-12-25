//! The configuration file of a signer node.

use serde::Deserialize;
use smpc_proto::{HexArray, tls::Pins};
use std::path::{Path, PathBuf};

/// A relative path starts at the directory of the configuration file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The name that the bundle and the policies use for this node.
    pub name: String,
    pub listen: String,
    pub data_dir: PathBuf,
    /// Every `*.toml` file in this directory is the policy of one key group.
    pub policy_dir: PathBuf,
    pub master_key: MasterKey,
    #[serde(rename = "coordinator", default)]
    pub coordinators: Vec<Coordinator>,
}

/// Exactly one source of the storage master key. REQ-SEC-006
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MasterKey {
    /// A file with 64 hexadecimal characters.
    File(PathBuf),
    /// `true`: ask at the terminal, or read one line from standard input.
    Passphrase(bool),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coordinator {
    pub name: String,
    pub fingerprints: Vec<HexArray<64>>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut config: Self =
            toml::from_str(&text).map_err(|error| format!("{}: {}", path.display(), error.message()))?;
        if config.name.is_empty() {
            return Err(format!("{}: the name is empty", path.display()));
        }
        if matches!(config.master_key, MasterKey::Passphrase(false)) {
            return Err(format!("{}: set master_key.file or master_key.passphrase = true", path.display()));
        }
        let directory = path.parent().unwrap_or(Path::new(""));
        config.data_dir = directory.join(&config.data_dir);
        config.policy_dir = directory.join(&config.policy_dir);
        if let MasterKey::File(file) = &mut config.master_key {
            *file = directory.join(&*file);
        }
        Ok(config)
    }

    /// The pinned coordinators. A node without one is an error, because nothing could reach it.
    pub fn pins(&self) -> Result<Pins, String> {
        if self.coordinators.is_empty() {
            return Err("the configuration has no [[coordinator]]".into());
        }
        Pins::new(self.coordinators.iter().map(|coordinator| {
            (coordinator.name.clone(), coordinator.fingerprints.iter().map(|pin| pin.0).collect())
        }))
    }
}
