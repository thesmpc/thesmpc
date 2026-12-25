//! The identity key of a signer node: one Ed25519 key and one ML-DSA-65 key.

use crate::{CryptoError, Secret32, point, pq, pq::PqKey, random_secret, secret_from};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use secrecy::ExposeSecret;

pub struct IdentityKey {
    ed_seed: Secret32,
    ed: Ed25519KeyPair,
    pq: PqKey,
    public: IdentityPublic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityPublic {
    pub ed25519: [u8; 32],
    pub ml_dsa_65: Vec<u8>,
}

/// Both signatures of one identity key over the same bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualSignature {
    pub ed25519: [u8; 64],
    pub ml_dsa_65: Vec<u8>,
}

impl IdentityKey {
    pub fn generate() -> Result<Self, CryptoError> {
        Self::build(random_secret()?, PqKey::generate()?)
    }

    pub fn from_seeds(ed25519: &[u8], ml_dsa_65: &[u8]) -> Result<Self, CryptoError> {
        Self::build(secret_from(ed25519)?, PqKey::from_seed(ml_dsa_65)?)
    }

    fn build(ed_seed: Secret32, pq: PqKey) -> Result<Self, CryptoError> {
        let ed = Ed25519KeyPair::from_seed_unchecked(ed_seed.expose_secret())
            .map_err(|_| CryptoError::Key("invalid Ed25519 seed"))?;
        let ed25519 = ed.public_key().as_ref().try_into().map_err(|_| CryptoError::Internal)?;
        let public = IdentityPublic { ed25519, ml_dsa_65: pq.public() };
        Ok(Self { ed_seed, ed, pq, public })
    }

    #[must_use]
    pub const fn public(&self) -> &IdentityPublic {
        &self.public
    }

    /// Returns the Ed25519 seed and the ML-DSA-65 seed for encrypted storage.
    #[must_use]
    pub const fn seeds(&self) -> (&Secret32, &Secret32) {
        (&self.ed_seed, self.pq.seed())
    }

    pub fn sign(&self, message: &[u8]) -> Result<DualSignature, CryptoError> {
        let ed25519 = self.ed.sign(message).as_ref().try_into().map_err(|_| CryptoError::Internal)?;
        Ok(DualSignature { ed25519, ml_dsa_65: self.pq.sign(message)? })
    }
}

impl IdentityPublic {
    pub fn new(ed25519: &[u8], ml_dsa_65: &[u8]) -> Result<Self, CryptoError> {
        pq::check_public(ml_dsa_65)?;
        Ok(Self { ed25519: point::check_point(ed25519)?, ml_dsa_65: ml_dsa_65.to_vec() })
    }

    /// Accepts the message only if both signatures verify.
    pub fn verify(&self, message: &[u8], signature: &DualSignature) -> Result<(), CryptoError> {
        point::verify_ed25519(&self.ed25519, message, &signature.ed25519)?;
        pq::verify(&self.ml_dsa_65, message, &signature.ml_dsa_65)
    }
}
