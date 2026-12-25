//! Strict checks for Ed25519 points and signatures.

use crate::CryptoError;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use frost_ed25519::VerifyingKey;

/// Accepts only a canonical, nonzero point of the prime-order subgroup.
pub fn check_point(bytes: &[u8]) -> Result<[u8; 32], CryptoError> {
    let point: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::Key("an Ed25519 point has 32 bytes"))?;
    VerifyingKey::deserialize(&point).map_err(|_| CryptoError::Key("not a valid Ed25519 point"))?;
    Ok(point)
}

/// Verifies an RFC 8032 signature with a library that takes no part in FROST.
pub fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    check_point(public)?;
    UnparsedPublicKey::new(&ED25519, public).verify(message, signature).map_err(|_| CryptoError::Signature)
}
