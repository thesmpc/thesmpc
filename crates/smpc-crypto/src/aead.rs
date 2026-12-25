//! AES-256-GCM with a random nonce for stored records.

use crate::{CryptoError, Secret32};
use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use secrecy::{ExposeSecret, SecretSlice};
use zeroize::Zeroizing;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

fn load(key: &Secret32) -> Result<RandomizedNonceKey, CryptoError> {
    RandomizedNonceKey::new(&AES_256_GCM, key.expose_secret()).map_err(|_| CryptoError::Internal)
}

/// Returns the nonce, the ciphertext, and the tag.
pub fn seal(key: &Secret32, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
    buffer.extend_from_slice(plaintext);
    let nonce = load(key)?
        .seal_in_place_append_tag(Aad::from(aad), &mut *buffer)
        .map_err(|_| CryptoError::Internal)?;
    let mut out = nonce.as_ref().to_vec();
    out.extend_from_slice(&buffer);
    Ok(out)
}

/// Decrypts the output of [`seal`].
pub fn open(key: &Secret32, aad: &[u8], sealed: &[u8]) -> Result<SecretSlice<u8>, CryptoError> {
    let (nonce, ciphertext) = sealed.split_first_chunk::<NONCE_LEN>().ok_or(CryptoError::Decrypt)?;
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    let plaintext = load(key)?
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buffer)
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(SecretSlice::from(plaintext.to_vec()))
}
