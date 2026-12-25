use crate::CryptoError;
use rand_core::{OsRng, RngCore};
use secrecy::SecretBox;

/// A 32-byte secret that is overwritten when it is dropped.
pub type Secret32 = SecretBox<[u8; 32]>;

/// Fills an array from the random generator of the operating system.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0; N];
    OsRng.try_fill_bytes(&mut out).map_err(|_| CryptoError::Internal)?;
    Ok(out)
}

/// Returns a new random secret.
pub fn random_secret() -> Result<Secret32, CryptoError> {
    let mut result = Ok(());
    let secret = SecretBox::init_with_mut(|bytes: &mut [u8; 32]| result = OsRng.try_fill_bytes(bytes));
    result.map_err(|_| CryptoError::Internal)?;
    Ok(secret)
}

/// Copies a 32-byte slice into a secret.
pub fn secret_from(bytes: &[u8]) -> Result<Secret32, CryptoError> {
    if bytes.len() != 32 {
        return Err(CryptoError::Encoding("a secret must have 32 bytes"));
    }
    Ok(SecretBox::init_with_mut(|out: &mut [u8; 32]| out.copy_from_slice(bytes)))
}
