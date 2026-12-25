//! The public data of a key group, its hashes, and offline verification of a signature.

use crate::{
    CryptoError, Hash, SessionId, Suite,
    encoding::{Reader, Writer, signing_payload},
    frost::FrostPublic,
    identity::IdentityPublic,
    point, pq, sha512,
};
use std::collections::{BTreeMap, BTreeSet};

const PACKAGE_TAG: &[u8] = b"THESMPC-v1.1-package";
const POLICY_TAG: &[u8] = b"THESMPC-v1.1-policy";
pub const MIN_THRESHOLD: u16 = 2;
pub const MAX_PARTICIPANTS: u16 = 15;

/// Checks `t` and `n` against the limits of the product.
pub const fn check_size(t: u16, n: u16) -> Result<(), CryptoError> {
    if t < MIN_THRESHOLD || t > n || n > MAX_PARTICIPANTS {
        return Err(CryptoError::Protocol("t or n is out of range"));
    }
    Ok(())
}

/// The public verification data of one share generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPublic {
    pub suite: Suite,
    pub t: u16,
    pub n: u16,
    pub frost: Option<FrostPublic>,
    /// The ML-DSA-65 public key of each participant. Empty for the FROST suite.
    pub pq: BTreeMap<u16, Vec<u8>>,
}

impl GroupPublic {
    /// Checks that exactly the parts of the suite are present for participants 1 through `n`, and each ML-DSA-65
    /// key. REQ-CRYP-019
    ///
    /// Two participants with one ML-DSA-65 key would count one signature twice, so that is an error too.
    pub fn new(
        suite: Suite,
        t: u16,
        n: u16,
        frost: Option<FrostPublic>,
        pq: BTreeMap<u16, Vec<u8>>,
    ) -> Result<Self, CryptoError> {
        check_size(t, n)?;
        let complete = |ids: Vec<u16>| ids.into_iter().eq(1..=n);
        let frost_fits = frost.as_ref().map_or(!suite.has_frost(), |part| {
            suite.has_frost() && part.t == t && complete(part.shares.keys().copied().collect())
        });
        for key in pq.values() {
            pq::check_public(key)?;
        }
        let distinct = pq.values().collect::<BTreeSet<_>>().len() == pq.len();
        let pq_fits =
            distinct && if suite.has_pq() { complete(pq.keys().copied().collect()) } else { pq.is_empty() };
        if !frost_fits || !pq_fits {
            return Err(CryptoError::Protocol("the public data does not match the suite"));
        }
        Ok(Self { suite, t, n, frost, pq })
    }

    /// Returns the `group_key` encoding of Section 12.1.
    #[must_use]
    pub fn group_key(&self) -> Vec<u8> {
        let mut writer = Writer::default();
        if let Some(frost) = &self.frost {
            writer = writer.raw(&frost.group);
        }
        if self.suite.has_pq() {
            writer = writer.u16(self.t).u16(self.n);
            writer = self.pq.iter().fold(writer, |writer, (id, key)| writer.u16(*id).raw(key));
        }
        writer.finish()
    }

    /// Returns the `verifying_shares` entry of each participant.
    #[must_use]
    pub fn verifying_shares(&self) -> BTreeMap<u16, Vec<u8>> {
        (1..=self.n)
            .map(|id| {
                let mut entry = Vec::new();
                if let Some(share) = self.frost.as_ref().and_then(|frost| frost.shares.get(&id)) {
                    entry.extend_from_slice(share);
                }
                entry.extend_from_slice(self.pq.get(&id).map_or(&[], Vec::as_slice));
                (id, entry)
            })
            .collect()
    }

    #[must_use]
    pub fn package_hash(&self) -> Hash {
        let writer = Writer::new(PACKAGE_TAG).u16(self.t).u16(self.n);
        let writer =
            self.verifying_shares().iter().fold(writer, |writer, (id, entry)| writer.u16(*id).raw(entry));
        sha512(&writer.finish())
    }

    #[must_use]
    pub fn group_key_hash(&self) -> Hash {
        sha512(&self.group_key())
    }

    /// Rebuilds the public data from the wire form and checks that both parts agree.
    pub fn from_parts(
        suite: Suite,
        t: u16,
        n: u16,
        group_key: &[u8],
        shares: &BTreeMap<u16, Vec<u8>>,
    ) -> Result<Self, CryptoError> {
        let point_len = if suite.has_frost() { 32 } else { 0 };
        let mut points = BTreeMap::new();
        let mut keys = BTreeMap::new();
        for (id, entry) in shares {
            let (point, key) = entry
                .split_at_checked(point_len)
                .ok_or(CryptoError::Encoding("a verifying share is too short"))?;
            if suite.has_frost() {
                points.insert(*id, point::check_point(point)?);
            }
            if suite.has_pq() {
                keys.insert(*id, key.to_vec());
            } else if !key.is_empty() {
                return Err(CryptoError::Encoding("a verifying share is too long"));
            }
        }
        let (group, _) = group_key
            .split_at_checked(point_len)
            .ok_or(CryptoError::Encoding("the group key is too short"))?;
        let frost = if suite.has_frost() {
            Some(FrostPublic { t, group: point::check_point(group)?, shares: points })
        } else {
            None
        };
        let public = Self::new(suite, t, n, frost, keys)?;
        if public.group_key() == group_key {
            Ok(public)
        } else {
            Err(CryptoError::Encoding("wrong group key"))
        }
    }
}

/// Returns the hash of the policy fields that never change for a key group.
#[must_use]
pub fn policy_hash(key_id: &str, suite: Suite, t: u16, roster: &[IdentityPublic]) -> Hash {
    let n = u16::try_from(roster.len()).unwrap_or(u16::MAX);
    let writer = Writer::new(POLICY_TAG).lp(key_id.as_bytes()).lp(suite.id().as_bytes()).u16(t).u16(n);
    let writer = (1..)
        .zip(roster)
        .fold(writer, |writer, (id, key): (u16, _)| writer.u16(id).raw(&key.ed25519).raw(&key.ml_dsa_65));
    sha512(&writer.finish())
}

/// Encodes a `signature_payload`. The signatures must already be valid.
#[must_use]
pub fn encode_signature(
    suite: Suite,
    t: u16,
    session: &SessionId,
    ed25519: Option<&[u8; 64]>,
    pq: &BTreeMap<u16, Vec<u8>>,
) -> Vec<u8> {
    let mut writer = Writer::default();
    if suite == Suite::Hybrid {
        writer = writer.raw(session);
    }
    if let Some(signature) = ed25519 {
        writer = writer.raw(signature);
    }
    if suite.has_pq() {
        writer = pq.iter().fold(writer.u16(t), |writer, (id, signature)| writer.u16(*id).raw(signature));
    }
    writer.finish()
}

/// Verifies a `signature_payload` without any other input than public data.
///
/// The caller can have the group key from any source, so its complete content is checked too. REQ-CRYP-020
///
/// Returns the participants of the quorum bundle. The list is empty for the FROST suite, because an
/// Ed25519 signature does not name its signers.
pub fn verify_signature(
    suite: Suite,
    group_key: &[u8],
    key_id: &str,
    digest: &[u8],
    signature: &[u8],
) -> Result<Vec<u16>, CryptoError> {
    let (mut key, mut input) = (Reader::new(group_key), Reader::new(signature));
    let session = if suite == Suite::Hybrid { input.array()? } else { [0; 32] };
    let payload = signing_payload(suite, key_id, digest, &session);
    if suite.has_frost() {
        point::verify_ed25519(&key.array()?, &payload, input.take(64)?)?;
    }
    let mut signers = Vec::new();
    if suite.has_pq() {
        let (t, n) = (key.u16()?, key.u16()?);
        check_size(t, n)?;
        let mut members = BTreeMap::new();
        let mut distinct = BTreeSet::new();
        for expected in 1..=n {
            if key.u16()? != expected {
                return Err(CryptoError::Encoding("the group key does not list all participants in order"));
            }
            let public = key.take(pq::PUBLIC_LEN)?;
            pq::check_public(public)?;
            if !distinct.insert(public) {
                return Err(CryptoError::Encoding(
                    "two participants of the group key have the same ML-DSA-65 key",
                ));
            }
            members.insert(expected, public);
        }
        if input.u16()? != t {
            return Err(CryptoError::Encoding("the quorum bundle does not have t entries"));
        }
        for _ in 0..t {
            let id = input.u16()?;
            if signers.last().is_some_and(|last| *last >= id) {
                return Err(CryptoError::Encoding("the quorum bundle is not in ascending order"));
            }
            let public =
                members.get(&id).ok_or(CryptoError::Encoding("unknown participant in the bundle"))?;
            pq::verify(public, &payload, input.take(pq::SIGNATURE_LEN)?)?;
            signers.push(id);
        }
    }
    key.finish()?;
    input.finish()?;
    Ok(signers)
}
