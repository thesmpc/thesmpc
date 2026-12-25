//! The storage master key. REQ-SEC-006, 020 to 023

use crate::config::{Config, MasterKey};
use smpc_crypto::{
    Secret32,
    encoding::from_hex,
    kdf::{SALT_LEN, derive_key},
    secret_from,
};
use smpc_proto::files::read_secret;
use std::{io::Read, os::unix::fs::MetadataExt, path::Path};
use zeroize::Zeroizing;

/// Reads the master key. `salt` belongs to the storage, and only a passphrase needs it.
pub fn master_key(config: &Config, salt: Option<&[u8; SALT_LEN]>, new: bool) -> Result<Secret32, String> {
    match (&config.master_key, salt) {
        (MasterKey::File(path), None) => read_file(path, &config.data_dir),
        (MasterKey::Passphrase(_), Some(salt)) => {
            let passphrase = read_secret("Passphrase of the signer storage: ", new)?;
            derive_key(passphrase.as_bytes(), salt).map_err(|error| error.to_string())
        }
        (MasterKey::File(_), Some(_)) => Err("this storage was created with a passphrase".into()),
        (MasterKey::Passphrase(_), None) => Err("this storage was created with a key file".into()),
    }
}

fn read_file(path: &Path, data_dir: &Path) -> Result<Secret32, String> {
    let wrong = |error: std::io::Error| format!("{}: {error}", path.display());
    let mut file = std::fs::File::open(path).map_err(wrong)?;
    let metadata = file.metadata().map_err(wrong)?;
    if metadata.mode() & 0o007 != 0 {
        return Err(format!("{}: other users can access the master key file", path.display()));
    }
    let storage = std::fs::metadata(data_dir).map_err(|error| format!("{}: {error}", data_dir.display()))?;
    if metadata.dev() == storage.dev() {
        return Err(format!("{}: the master key file is on the same device as the storage", path.display()));
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text).map_err(wrong)?;
    let bytes = from_hex(text.trim_end()).map(Zeroizing::new);
    let key = bytes.and_then(|bytes| secret_from(&bytes));
    key.map_err(|_| format!("{}: the file must contain 64 hexadecimal characters", path.display()))
}
