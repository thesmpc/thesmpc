//! ML-DSA-65 keys and signatures with the empty context.

use crate::{CryptoError, Secret32, random_secret, secret_from};
use aws_lc_rs::signature::{KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey};
use secrecy::ExposeSecret;

pub const PUBLIC_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;

/// One ML-DSA-65 private key. The seed is the stored form.
pub struct PqKey {
    seed: Secret32,
    pair: PqdsaKeyPair,
}

impl PqKey {
    pub fn generate() -> Result<Self, CryptoError> {
        Self::from_secret(random_secret()?)
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Self::from_secret(secret_from(seed)?)
    }

    fn from_secret(seed: Secret32) -> Result<Self, CryptoError> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed.expose_secret())
            .map_err(|_| CryptoError::Key("invalid ML-DSA-65 seed"))?;
        Ok(Self { seed, pair })
    }

    #[must_use]
    pub const fn seed(&self) -> &Secret32 {
        &self.seed
    }

    #[must_use]
    pub fn public(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    /// Signs with the hedged variant of FIPS 204.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut signature = vec![0; SIGNATURE_LEN];
        let length = self.pair.sign(message, &mut signature).map_err(|_| CryptoError::Internal)?;
        if length == SIGNATURE_LEN { Ok(signature) } else { Err(CryptoError::Internal) }
    }
}

/// Accepts only the raw form of a public key. The library also accepts a second encoding.
pub fn check_public(public: &[u8]) -> Result<(), CryptoError> {
    if public.len() != PUBLIC_LEN {
        return Err(CryptoError::Key("an ML-DSA-65 public key has 1952 bytes"));
    }
    UnparsedPublicKey::new(&ML_DSA_65, public)
        .parse()
        .map(drop)
        .map_err(|_| CryptoError::Key("invalid ML-DSA-65 public key"))
}

pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    if public.len() != PUBLIC_LEN || signature.len() != SIGNATURE_LEN {
        return Err(CryptoError::Signature);
    }
    UnparsedPublicKey::new(&ML_DSA_65, public).verify(message, signature).map_err(|_| CryptoError::Signature)
}
