//! Cryptographic operations and canonical encodings of THESMPC.
//!
//! This crate does no input or output. `SPEC.md` Section 12.1 defines every encoding.
#![forbid(unsafe_code)]

// REQ-LANG-027. See .cargo/config.toml.
#[cfg(not(curve25519_dalek_backend = "serial"))]
compile_error!("build with --cfg curve25519_dalek_backend=\"serial\" because of RUSTSEC-2026-0620");

pub mod aead;
pub mod encoding;
pub mod envelope;
mod error;
pub mod frost;
pub mod group;
pub mod identity;
pub mod json;
pub mod kdf;
pub mod point;
pub mod pq;
pub mod seal;
mod secret;
mod suite;
pub mod token;

pub use error::CryptoError;
pub use secret::{Secret32, random_bytes, random_secret, secret_from};
pub use suite::Suite;

use aws_lc_rs::digest;

/// The length of a SHA-512 hash in bytes.
pub const HASH_LEN: usize = 64;
pub type Hash = [u8; HASH_LEN];
pub type SessionId = [u8; 32];

/// Returns the SHA-512 hash of `data`.
#[must_use]
pub fn sha512(data: &[u8]) -> Hash {
    let mut out = [0; HASH_LEN];
    out.copy_from_slice(digest::digest(&digest::SHA512, data).as_ref());
    out
}
