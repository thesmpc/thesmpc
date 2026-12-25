//! Transport of one DKG share between two signer nodes: X25519 plus ML-KEM-768, HKDF-SHA512, and AES-256-GCM.

use crate::{CryptoError, Secret32, SessionId, aead, encoding::Writer};
use aws_lc_rs::{
    agreement::{PrivateKey, UnparsedPublicKey, X25519, agree},
    hkdf,
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

pub const X25519_LEN: usize = 32;
pub const ML_KEM_PUBLIC_LEN: usize = 1184;
pub const ML_KEM_CIPHERTEXT_LEN: usize = 1088;
/// Ephemeral point, KEM ciphertext, nonce, encrypted share, and tag.
pub const SEALED_LEN: usize = X25519_LEN + ML_KEM_CIPHERTEXT_LEN + aead::NONCE_LEN + 32 + aead::TAG_LEN;

const SHARE_TAG: &[u8] = b"THESMPC-v1.1-share";

/// The KEM key of one signer node for one session. It exists only in memory.
pub struct KemKey {
    x25519: PrivateKey,
    ml_kem: DecapsulationKey,
    public: KemPublic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemPublic {
    pub x25519: [u8; X25519_LEN],
    pub ml_kem_768: Vec<u8>,
}

/// The session and the direction that one sealed share is bound to.
#[derive(Clone, Copy)]
pub struct Route<'a> {
    pub session: &'a SessionId,
    pub sender: u16,
    pub receiver: u16,
}

impl KemKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let x25519 = PrivateKey::generate(&X25519).map_err(|_| CryptoError::Internal)?;
        let ml_kem = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| CryptoError::Internal)?;
        let public = KemPublic {
            x25519: public_of(&x25519)?,
            ml_kem_768: ml_kem
                .encapsulation_key()
                .and_then(|key| key.key_bytes().map(|bytes| bytes.as_ref().to_vec()))
                .map_err(|_| CryptoError::Internal)?,
        };
        Ok(Self { x25519, ml_kem, public })
    }

    #[must_use]
    pub const fn public(&self) -> &KemPublic {
        &self.public
    }

    /// Decrypts a share that [`seal_share`] created for this key and this route.
    pub fn open_share(&self, route: Route<'_>, sealed: &[u8]) -> Result<Secret32, CryptoError> {
        if sealed.len() != SEALED_LEN {
            return Err(CryptoError::Encoding("wrong length of a sealed share"));
        }
        let (ephemeral, rest) = sealed.split_at(X25519_LEN);
        let (ciphertext, record) = rest.split_at(ML_KEM_CIPHERTEXT_LEN);
        let pq_secret =
            self.ml_kem.decapsulate(Ciphertext::from(ciphertext)).map_err(|_| CryptoError::Decrypt)?;
        let info = share_info(route, ephemeral, &self.public.x25519, ciphertext);
        let key = share_key(&self.x25519, ephemeral, pq_secret.as_ref(), &info)?;
        crate::secret_from(aead::open(&key, &info, record)?.expose_secret())
    }
}

/// Encrypts one share for the receiver of the route.
pub fn seal_share(to: &KemPublic, route: Route<'_>, share: &Secret32) -> Result<Vec<u8>, CryptoError> {
    let ephemeral = PrivateKey::generate(&X25519).map_err(|_| CryptoError::Internal)?;
    let ephemeral_public = public_of(&ephemeral)?;
    let (ciphertext, pq_secret) = EncapsulationKey::new(&ML_KEM_768, &to.ml_kem_768)
        .map_err(|_| CryptoError::Key("invalid ML-KEM-768 public key"))?
        .encapsulate()
        .map_err(|_| CryptoError::Internal)?;
    let info = share_info(route, &ephemeral_public, &to.x25519, ciphertext.as_ref());
    let key = share_key(&ephemeral, &to.x25519, pq_secret.as_ref(), &info)?;
    let record = aead::seal(&key, &info, share.expose_secret())?;
    Ok(Writer::default().raw(&ephemeral_public).raw(ciphertext.as_ref()).raw(&record).finish())
}

fn public_of(key: &PrivateKey) -> Result<[u8; X25519_LEN], CryptoError> {
    let public = key.compute_public_key().map_err(|_| CryptoError::Internal)?;
    public.as_ref().try_into().map_err(|_| CryptoError::Internal)
}

fn share_info(route: Route<'_>, ephemeral: &[u8], receiver: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    Writer::new(SHARE_TAG)
        .raw(route.session)
        .u16(route.sender)
        .u16(route.receiver)
        .raw(ephemeral)
        .raw(receiver)
        .raw(ciphertext)
        .finish()
}

/// Derives the AES key from both shared secrets. The library rejects an all-zero X25519 result.
fn share_key(own: &PrivateKey, peer: &[u8], pq_secret: &[u8], info: &[u8]) -> Result<Secret32, CryptoError> {
    agree(
        own,
        UnparsedPublicKey::new(&X25519, peer),
        CryptoError::Key("invalid X25519 public key"),
        |classical| {
            let mut input = Zeroizing::new(Vec::with_capacity(pq_secret.len() + classical.len()));
            input.extend_from_slice(pq_secret);
            input.extend_from_slice(classical);
            let mut result = Ok(());
            let key = SecretBox::init_with_mut(|out: &mut [u8; 32]| {
                result = hkdf::Salt::new(hkdf::HKDF_SHA512, &[])
                    .extract(&input)
                    .expand(&[info], &aws_lc_rs::aead::AES_256_GCM)
                    .and_then(|okm| okm.fill(out));
            });
            result.map_err(|_| CryptoError::Internal)?;
            Ok(key)
        },
    )
}
