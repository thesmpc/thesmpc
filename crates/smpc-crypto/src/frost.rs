//! A wrapper around `frost-ed25519` that makes the unsafe orders of use impossible to write.
//!
//! - [`Round2Secret`] keeps the Round 1 set that it verified. The last DKG step takes no second set.
//! - [`NoncePair`] is consumed by [`sign_share`], so one pair cannot sign twice.

use crate::{CryptoError, Secret32, group::check_size, point, secret_from};
use frost_ed25519::{
    CheaterDetection, Ed25519Group, Ed25519ScalarField, Error, Field, Group, Identifier, Signature,
    SigningPackage, aggregate_custom,
    keys::{
        KeyPackage, PublicKeyPackage, SigningShare, VerifiableSecretSharingCommitment, VerifyingShare,
        dkg::{self, part1, part2, part3},
        refresh::{refresh_dkg_part1, refresh_dkg_part2, refresh_dkg_shares},
    },
    rand_core::{CryptoRng, OsRng, RngCore},
    round1::{self, NonceCommitment, SigningCommitments, SigningNonces},
    round2::{self, SignatureShare},
};
use secrecy::ExposeSecret;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The FROST half of the public data of one share generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrostPublic {
    pub t: u16,
    pub group: [u8; 32],
    pub shares: BTreeMap<u16, [u8; 32]>,
}

/// The FROST key share of one participant with the public data of its generation.
pub struct KeyShare {
    pub id: u16,
    pub secret: Secret32,
    pub public: FrostPublic,
}

/// The public Round 1 data of one participant. A refresh has no proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round1Public {
    pub commitments: Vec<[u8; 32]>,
    pub proof: Option<[u8; 64]>,
}

/// The purpose of one DKG run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Create,
    Refresh,
}

pub struct Round1Secret {
    purpose: Purpose,
    id: u16,
    size: (u16, u16),
    inner: dkg::round1::SecretPackage,
    /// A refresh sends no proof, but the library type needs one. It never verifies this value.
    placeholder: Signature,
}

pub struct Round2Secret {
    purpose: Purpose,
    id: u16,
    t: u16,
    inner: dkg::round2::SecretPackage,
    peers: BTreeMap<Identifier, dkg::round1::Package>,
    commitments: BTreeMap<u16, Vec<[u8; 32]>>,
}

fn identifier(id: u16) -> Result<Identifier, CryptoError> {
    Identifier::try_from(id).map_err(|_| CryptoError::Protocol("participant 0 does not exist"))
}

/// Finds the participant number of a library identifier.
fn number(wanted: &Identifier) -> u16 {
    (1..=crate::group::MAX_PARTICIPANTS)
        .find(|id| Identifier::try_from(*id).as_ref() == Ok(wanted))
        .unwrap_or(0)
}

fn fixed<const N: usize>(bytes: Result<Vec<u8>, Error>) -> Result<[u8; N], CryptoError> {
    bytes.ok().and_then(|bytes| bytes.try_into().ok()).ok_or(CryptoError::Internal)
}

/// DKG step 1: creates the secret polynomial of one participant.
pub fn dkg_round1(
    purpose: Purpose,
    id: u16,
    t: u16,
    n: u16,
) -> Result<(Round1Secret, Round1Public), CryptoError> {
    check_size(t, n)?;
    if id == 0 || id > n {
        return Err(CryptoError::Protocol("the participant is not in the group"));
    }
    let step = match purpose {
        Purpose::Create => part1(identifier(id)?, n, t, OsRng),
        Purpose::Refresh => refresh_dkg_part1(identifier(id)?, n, t, OsRng),
    };
    let (inner, package) = step.map_err(|_| CryptoError::Internal)?;
    let commitments = package
        .commitment()
        .serialize()
        .map_err(|_| CryptoError::Internal)?
        .into_iter()
        .map(|point| point.try_into().map_err(|_| CryptoError::Internal))
        .collect::<Result<_, _>>()?;
    let placeholder = *package.proof_of_knowledge();
    let proof = match purpose {
        Purpose::Create => Some(fixed(placeholder.serialize())?),
        Purpose::Refresh => None,
    };
    Ok((Round1Secret { purpose, id, size: (t, n), inner, placeholder }, Round1Public { commitments, proof }))
}

/// DKG step 2: verifies the Round 1 data of every peer and returns one secret share for each of them.
pub fn dkg_round2(
    secret: Round1Secret,
    peers: &BTreeMap<u16, Round1Public>,
) -> Result<(Round2Secret, BTreeMap<u16, Secret32>), CryptoError> {
    let (t, n) = secret.size;
    if !peers.keys().copied().eq((1..=n).filter(|id| *id != secret.id)) {
        return Err(CryptoError::Protocol("the Round 1 set is not complete"));
    }
    let expected = match secret.purpose {
        Purpose::Create => t,
        Purpose::Refresh => t - 1,
    };
    let mut packages = BTreeMap::new();
    for (id, peer) in peers {
        let bad = CryptoError::BadCommitment(*id);
        if peer.commitments.len() != usize::from(expected) {
            return Err(bad);
        }
        let commitment =
            VerifiableSecretSharingCommitment::deserialize(&peer.commitments).map_err(|_| bad.clone())?;
        let proof = match (secret.purpose, &peer.proof) {
            (Purpose::Create, Some(proof)) => Signature::deserialize(proof).map_err(|_| bad.clone())?,
            (Purpose::Refresh, None) => secret.placeholder,
            _ => return Err(bad),
        };
        packages.insert(identifier(*id)?, dkg::round1::Package::new(commitment, proof));
    }
    let step = match secret.purpose {
        Purpose::Create => part2(secret.inner, &packages),
        Purpose::Refresh => refresh_dkg_part2(secret.inner, &packages),
    };
    let (inner, shares) = step.map_err(|error| match error {
        Error::InvalidProofOfKnowledge { culprit } => CryptoError::BadCommitment(number(&culprit)),
        _ => CryptoError::Protocol("the Round 1 set is not acceptable"),
    })?;
    let shares = shares
        .iter()
        .map(|(id, share)| {
            let bytes = Zeroizing::new(share.signing_share().serialize());
            Ok((number(id), secret_from(&bytes)?))
        })
        .collect::<Result<_, CryptoError>>()?;
    let commitments = peers.iter().map(|(id, peer)| (*id, peer.commitments.clone())).collect();
    Ok((
        Round2Secret { purpose: secret.purpose, id: secret.id, t, inner, peers: packages, commitments },
        shares,
    ))
}

/// Checks one share against the commitments of its sender.
///
/// The library does the same check, but in a refresh it does not say which share is bad.
fn share_matches(purpose: Purpose, commitments: &[[u8; 32]], id: u16, share: &Secret32) -> bool {
    let mut position = [0; 32];
    if let Some(low) = position.first_chunk_mut() {
        *low = id.to_le_bytes();
    }
    let (Ok(position), Ok(share)) =
        (Ed25519ScalarField::deserialize(&position), Ed25519ScalarField::deserialize(share.expose_secret()))
    else {
        return false;
    };
    let mut expected = Ed25519Group::identity();
    for commitment in commitments.iter().rev() {
        let Ok(point) = Ed25519Group::deserialize(commitment) else { return false };
        expected = expected * position + point;
    }
    if purpose == Purpose::Refresh {
        // The constant term of a refresh polynomial is zero, and the package omits it.
        expected *= position;
    }
    Ed25519Group::generator() * share == expected
}

/// DKG step 3: verifies the received shares and returns the new key share.
///
/// `base` is the current key share. A refresh needs it, and a creation must not have it.
pub fn dkg_finalize(
    secret: &Round2Secret,
    shares: &BTreeMap<u16, Secret32>,
    base: Option<&KeyShare>,
) -> Result<KeyShare, CryptoError> {
    if !shares.keys().eq(secret.commitments.keys()) {
        return Err(CryptoError::Protocol("the set of shares is not complete"));
    }
    let mut packages = BTreeMap::new();
    for ((id, share), commitments) in shares.iter().zip(secret.commitments.values()) {
        if !share_matches(secret.purpose, commitments, secret.id, share) {
            return Err(CryptoError::BadShare(*id));
        }
        let share =
            SigningShare::deserialize(share.expose_secret()).map_err(|_| CryptoError::BadShare(*id))?;
        packages.insert(identifier(*id)?, dkg::round2::Package::new(share));
    }
    let step = match (secret.purpose, base) {
        (Purpose::Create, None) => part3(&secret.inner, &secret.peers, &packages),
        (Purpose::Refresh, Some(base)) if base.id == secret.id && base.public.t == secret.t => {
            let (key, public) = base.load()?;
            refresh_dkg_shares(&secret.inner, &secret.peers, &packages, public, key)
        }
        _ => return Err(CryptoError::Protocol("the base share does not match the session")),
    };
    let (key, public) = step.map_err(|_| CryptoError::Protocol("the key share is not acceptable"))?;
    let public = FrostPublic::store(&public, secret.t)?;
    if base.is_some_and(|base| base.public.group != public.group) {
        return Err(CryptoError::Protocol("the refresh changed the group key"));
    }
    let bytes = Zeroizing::new(key.signing_share().serialize());
    KeyShare::new(secret.id, secret_from(&bytes)?, public)
}

impl FrostPublic {
    fn store(public: &PublicKeyPackage, t: u16) -> Result<Self, CryptoError> {
        let group = point::check_point(&fixed::<32>(public.verifying_key().serialize())?)?;
        let shares = public
            .verifying_shares()
            .iter()
            .map(|(id, share)| Ok((number(id), fixed(share.serialize())?)))
            .collect::<Result<_, CryptoError>>()?;
        Ok(Self { t, group, shares })
    }

    fn load(&self) -> Result<PublicKeyPackage, CryptoError> {
        let bad = |_| CryptoError::Key("invalid FROST public data");
        let mut shares = BTreeMap::new();
        for (id, share) in &self.shares {
            shares.insert(identifier(*id)?, VerifyingShare::deserialize(share).map_err(bad)?);
        }
        let group = frost_ed25519::VerifyingKey::deserialize(&self.group).map_err(bad)?;
        Ok(PublicKeyPackage::new(shares, group, Some(self.t)))
    }
}

impl KeyShare {
    /// Accepts a key share only if it matches its own verifying share.
    pub fn new(id: u16, secret: Secret32, public: FrostPublic) -> Result<Self, CryptoError> {
        let share = SigningShare::deserialize(secret.expose_secret())
            .map_err(|_| CryptoError::Key("the key share is not a valid scalar"))?;
        let expected: [u8; 32] = fixed(VerifyingShare::from(share).serialize())?;
        if public.shares.get(&id) != Some(&expected) {
            return Err(CryptoError::Protocol("the key share does not match its verifying share"));
        }
        Ok(Self { id, secret, public })
    }

    fn load(&self) -> Result<(KeyPackage, PublicKeyPackage), CryptoError> {
        let public = self.public.load()?;
        let share =
            SigningShare::deserialize(self.secret.expose_secret()).map_err(|_| CryptoError::Internal)?;
        let own = VerifyingShare::from(share);
        let key = KeyPackage::new(identifier(self.id)?, share, own, *public.verifying_key(), self.public.t);
        Ok((key, public))
    }
}

/// The public commit pair of one participant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitPair {
    pub id: u16,
    pub hiding: [u8; 32],
    pub binding: [u8; 32],
}

/// One single-use nonce pair with its public commit pair.
pub struct NoncePair {
    nonces: SigningNonces,
    commit: CommitPair,
}

impl NoncePair {
    pub fn generate(share: &KeyShare) -> Result<Self, CryptoError> {
        Self::generate_with(share, &mut OsRng)
    }

    fn generate_with(share: &KeyShare, rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, CryptoError> {
        let (key, _) = share.load()?;
        let (nonces, public) = round1::commit(key.signing_share(), rng);
        let commit = CommitPair {
            id: share.id,
            hiding: fixed(public.hiding().serialize())?,
            binding: fixed(public.binding().serialize())?,
        };
        Ok(Self { nonces, commit })
    }

    #[must_use]
    pub const fn commit(&self) -> CommitPair {
        self.commit
    }
}

/// Checks the points of one commit pair.
pub fn check_commit(commit: &CommitPair) -> Result<(), CryptoError> {
    signing_package(std::slice::from_ref(commit), &[]).map(drop)
}

/// Checks a commit list: `t` entries, ascending, all inside the group, and all points valid.
pub fn check_commits(public: &FrostPublic, commits: &[CommitPair]) -> Result<(), CryptoError> {
    let ordered = commits.is_sorted_by(|left, right| left.id < right.id);
    let members = commits.iter().all(|commit| public.shares.contains_key(&commit.id));
    if commits.len() != usize::from(public.t) || !ordered || !members {
        return Err(CryptoError::Protocol("the commit list is not acceptable"));
    }
    signing_package(commits, &[]).map(drop)
}

fn signing_package(commits: &[CommitPair], message: &[u8]) -> Result<SigningPackage, CryptoError> {
    let mut list = BTreeMap::new();
    for commit in commits {
        let point =
            |bytes| NonceCommitment::deserialize(bytes).map_err(|_| CryptoError::Key("invalid commit point"));
        list.insert(
            identifier(commit.id)?,
            SigningCommitments::new(point(&commit.hiding)?, point(&commit.binding)?),
        );
    }
    Ok(SigningPackage::new(list, message))
}

/// Signs once and consumes the nonce pair, whatever the result.
pub fn sign_share(
    pair: NoncePair,
    share: &KeyShare,
    commits: &[CommitPair],
    message: &[u8],
) -> Result<[u8; 32], CryptoError> {
    check_commits(&share.public, commits)?;
    if !commits.contains(&pair.commit) {
        return Err(CryptoError::Protocol("the own commit pair is not in the commit list"));
    }
    let (key, _) = share.load()?;
    let signature = round2::sign(&signing_package(commits, message)?, &pair.nonces, &key)
        .map_err(|_| CryptoError::Protocol("the signature share could not be computed"))?;
    signature.serialize().try_into().map_err(|_| CryptoError::Internal)
}

/// Combines `t` signature shares and names every participant with an invalid share.
pub fn aggregate(
    public: &FrostPublic,
    commits: &[CommitPair],
    shares: &BTreeMap<u16, [u8; 32]>,
    message: &[u8],
) -> Result<[u8; 64], CryptoError> {
    check_commits(public, commits)?;
    let mut list = BTreeMap::new();
    let mut malformed = Vec::new();
    for (id, share) in shares {
        match SignatureShare::deserialize(share) {
            Ok(share) => drop(list.insert(identifier(*id)?, share)),
            Err(_) => malformed.push(*id),
        }
    }
    if !malformed.is_empty() {
        return Err(CryptoError::Cheaters(malformed));
    }
    let package = signing_package(commits, message)?;
    let signature = aggregate_custom(&package, &list, &public.load()?, CheaterDetection::AllCheaters);
    let signature = signature.map_err(|error| match error {
        Error::InvalidSignatureShare { culprits } => {
            CryptoError::Cheaters(culprits.iter().map(number).collect())
        }
        _ => CryptoError::Protocol("the signature shares could not be combined"),
    })?;
    let signature = fixed(signature.serialize())?;
    point::verify_ed25519(&public.group, message, &signature)?;
    Ok(signature)
}

#[cfg(test)]
#[path = "frost_tests.rs"]
mod tests;
