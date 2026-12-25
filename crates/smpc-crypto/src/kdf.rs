//! Argon2id with the second recommended option of RFC 9106.

use crate::{CryptoError, Secret32};
use argon2::{Algorithm, Argon2, Params, Version};
use secrecy::SecretBox;

pub const SALT_LEN: usize = 16;
const MEMORY_KIB: u32 = 64 * 1024;
const ITERATIONS: u32 = 3;
const LANES: u32 = 4;

/// Derives a 256-bit key from a passphrase.
pub fn derive_key(passphrase: &[u8], salt: &[u8; SALT_LEN]) -> Result<Secret32, CryptoError> {
    let params = Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(32)).map_err(|_| CryptoError::Internal)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut result = Ok(());
    let key = SecretBox::init_with_mut(|out: &mut [u8; 32]| {
        result = argon.hash_password_into(passphrase, salt, out);
    });
    result.map_err(|_| CryptoError::Internal)?;
    Ok(key)
}
