//! Complete protocol runs: creation, signing, refresh, and misbehaving participants.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use smpc_crypto::{
    CryptoError, SessionId, Suite,
    encoding::signing_payload,
    envelope::{Envelope, Header, Kind, NO_BASE, Round1Body, transcript_hash},
    frost::{self, CommitPair, KeyShare, NoncePair, Purpose, Round1Public},
    group::{self, GroupPublic},
    identity::IdentityKey,
    pq::PqKey,
    seal::{KemKey, Route, seal_share},
};
use std::collections::BTreeMap;

type Shares = BTreeMap<u16, KeyShare>;

fn others(map: &BTreeMap<u16, Round1Public>, id: u16) -> BTreeMap<u16, Round1Public> {
    map.iter().filter(|(key, _)| **key != id).map(|(key, value)| (*key, value.clone())).collect()
}

fn run_dkg(purpose: Purpose, t: u16, n: u16, base: Option<&Shares>) -> Shares {
    let (mut secrets, mut public) = (BTreeMap::new(), BTreeMap::new());
    for id in 1..=n {
        let (secret, own) = frost::dkg_round1(purpose, id, t, n).unwrap();
        secrets.insert(id, secret);
        public.insert(id, own);
    }
    let (mut second, mut mail) = (BTreeMap::new(), BTreeMap::<u16, BTreeMap<u16, _>>::new());
    for (id, secret) in secrets {
        let (next, shares) = frost::dkg_round2(secret, &others(&public, id)).unwrap();
        second.insert(id, next);
        for (to, share) in shares {
            mail.entry(to).or_default().insert(id, share);
        }
    }
    second
        .iter()
        .map(|(id, secret)| {
            let base = base.map(|shares| &shares[id]);
            (*id, frost::dkg_finalize(secret, &mail[id], base).unwrap())
        })
        .collect()
}

fn sign(
    shares: &Shares,
    signers: &[u16],
    message: &[u8],
    spoil: Option<u16>,
) -> Result<[u8; 64], CryptoError> {
    let pairs: Vec<_> = signers.iter().map(|id| NoncePair::generate(&shares[id]).unwrap()).collect();
    let commits: Vec<CommitPair> = pairs.iter().map(NoncePair::commit).collect();
    let mut signed = BTreeMap::new();
    for (pair, id) in pairs.into_iter().zip(signers) {
        let mut share = frost::sign_share(pair, &shares[id], &commits, message)?;
        if spoil == Some(*id) {
            share[0] ^= 1;
        }
        signed.insert(*id, share);
    }
    frost::aggregate(&shares[&signers[0]].public, &commits, &signed, message)
}

fn subsets(n: u16, size: u32) -> Vec<Vec<u16>> {
    (0_u32..1 << n)
        .filter(|bits| bits.count_ones() == size)
        .map(|bits| (1..=n).filter(|id| bits >> (id - 1) & 1 == 1).collect())
        .collect()
}

/// REQ-DKG-001 to 006, 010, 015, 017, 018, REQ-CRYP-006, 007
#[test]
fn every_quorum_signs_and_no_smaller_group_can() {
    for (t, n) in [(2, 2), (2, 3), (3, 5), (2, 5)] {
        let shares = run_dkg(Purpose::Create, t, n, None);
        for signers in subsets(n, t.into()) {
            assert!(sign(&shares, &signers, b"message", None).is_ok(), "{signers:?} of {n}");
        }
        for signers in subsets(n, u32::from(t) - 1) {
            assert!(sign(&shares, &signers, b"message", None).is_err(), "{signers:?} of {n}");
        }
    }
}

/// REQ-REFR-001, 002, 006, 007
#[test]
fn a_refresh_keeps_the_group_key_and_replaces_every_share() {
    let old = run_dkg(Purpose::Create, 2, 3, None);
    let new = run_dkg(Purpose::Refresh, 2, 3, Some(&old));
    for id in 1..=3 {
        assert_eq!(old[&id].public.group, new[&id].public.group);
        assert_ne!(old[&id].public.shares[&id], new[&id].public.shares[&id]);
    }
    for signers in subsets(3, 2) {
        assert!(sign(&new, &signers, b"message", None).is_ok());
    }
    // REQ-TEST-012: one share of each generation gives no valid signature.
    let mut mixed = new;
    mixed.insert(2, run_dkg(Purpose::Refresh, 2, 3, Some(&old)).remove(&2).unwrap());
    assert_eq!(sign(&mixed, &[1, 2], b"message", None), Err(CryptoError::Cheaters(vec![2])));
}

/// REQ-AUD-004, REQ-AUD-007, REQ-CRYP-015: no signature with a bad share leaves the aggregation.
#[test]
fn a_bad_signature_share_names_its_sender_in_every_position() {
    let shares = run_dkg(Purpose::Create, 3, 5, None);
    for signers in [[1, 2, 3], [1, 3, 5], [3, 4, 5]] {
        for cheater in signers {
            assert_eq!(
                sign(&shares, &signers, b"m", Some(cheater)),
                Err(CryptoError::Cheaters(vec![cheater]))
            );
        }
    }
}

/// REQ-DKG-008, 009, 016, REQ-REFR-004, 005
#[test]
fn bad_round_1_data_and_bad_shares_name_their_sender() {
    for purpose in [Purpose::Create, Purpose::Refresh] {
        let base = run_dkg(Purpose::Create, 2, 3, None);
        let base = (purpose == Purpose::Refresh).then_some(&base[&1]);
        let start = || {
            let (secrets, public): (Vec<_>, Vec<_>) =
                (1..=3).map(|id| frost::dkg_round1(purpose, id, 2, 3).unwrap()).unzip();
            (secrets, (1..).zip(public).collect::<BTreeMap<u16, _>>())
        };
        let changes: [fn(&mut Round1Public); 4] = [
            |data| data.commitments.push(data.commitments[0]),
            |data| data.commitments.truncate(data.commitments.len() - 1),
            |data| data.commitments[0] = [0; 32],
            |data| data.proof = if data.proof.is_some() { None } else { Some([1; 64]) },
        ];
        for change in changes {
            let (secrets, mut public) = start();
            change(public.get_mut(&2).unwrap());
            let result = frost::dkg_round2(secrets.into_iter().next().unwrap(), &others(&public, 1));
            assert_eq!(result.err(), Some(CryptoError::BadCommitment(2)), "{purpose:?}");
        }
        if purpose == Purpose::Create {
            let (secrets, mut public) = start();
            // A valid proof of another participant does not fit.
            public.get_mut(&2).unwrap().proof = public[&3].proof;
            let result = frost::dkg_round2(secrets.into_iter().next().unwrap(), &others(&public, 1));
            assert_eq!(result.err(), Some(CryptoError::BadCommitment(2)));
        }
        let (secrets, public) = start();
        let (mut second, mut mail) = (Vec::new(), BTreeMap::new());
        for (id, secret) in (1..).zip(secrets) {
            let (next, mut shares) = frost::dkg_round2(secret, &others(&public, id)).unwrap();
            second.push(next);
            if id != 1 {
                mail.insert(id, shares.remove(&1).unwrap());
            }
        }
        assert!(frost::dkg_finalize(&second[0], &mail, base).is_ok());
        mail.insert(
            3,
            smpc_crypto::secret_from(&[5; 31].into_iter().chain([0]).collect::<Vec<_>>()).unwrap(),
        );
        assert_eq!(frost::dkg_finalize(&second[0], &mail, base).err(), Some(CryptoError::BadShare(3)));
    }
}

/// REQ-SIGN-013, 014, 030
#[test]
fn a_changed_commit_list_is_rejected() {
    let shares = run_dkg(Purpose::Create, 2, 3, None);
    let pair = |id| NoncePair::generate(&shares[&id]).unwrap();
    let (first, second) = (pair(1).commit(), pair(2).commit());
    let outside = CommitPair { id: 4, ..second };
    let zero = CommitPair { hiding: [0; 32], ..second };
    let own = |list: &dyn Fn(CommitPair) -> Vec<CommitPair>| {
        let pair = pair(1);
        let list = list(pair.commit());
        frost::sign_share(pair, &shares[&1], &list, b"m").is_ok()
    };
    assert!(own(&|own| vec![own, second]));
    assert!(!own(&|own| vec![own]));
    assert!(!own(&|own| vec![second, own]));
    assert!(!own(&|own| vec![own, own]));
    assert!(!own(&|own| vec![own, outside]));
    assert!(!own(&|own| vec![own, zero]));
    assert!(!own(&|_| vec![first, second]));
    assert!(!own(&|own| vec![own, second, pair(3).commit()]));
}

/// REQ-SEC-012, REQ-DKG-007
#[test]
fn an_envelope_needs_both_signatures_and_every_field() {
    let (key, other) = (IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap());
    let header = Header {
        kind: Kind::Round1,
        session: [1; 32],
        key_id: "key".into(),
        suite: Some(Suite::Hybrid),
        policy_hash: [2; 64],
        sender: 1,
        receiver: 0,
        base: NO_BASE,
    };
    let good = Envelope::sign(header.clone(), vec![1, 2], &key).unwrap();
    assert!(good.verify(key.public()).is_ok());
    assert_eq!(Envelope::decode(&good.signed_bytes(), good.signature.clone()).unwrap(), good);
    assert!(good.verify(other.public()).is_err());
    let foreign = Envelope::sign(header.clone(), vec![1, 2], &other).unwrap();
    let mut half = good.clone();
    half.signature.ed25519 = foreign.signature.ed25519;
    assert!(half.verify(key.public()).is_err());
    let mut half = good.clone();
    half.signature.ml_dsa_65 = foreign.signature.ml_dsa_65;
    assert!(half.verify(key.public()).is_err());
    let changes: [fn(&mut Envelope); 9] = [
        |e| e.header.kind = Kind::Share,
        |e| e.header.session[31] ^= 1,
        |e| e.header.key_id.push('x'),
        |e| e.header.suite = None,
        |e| e.header.policy_hash[0] ^= 1,
        |e| e.header.sender = 2,
        |e| e.header.receiver = 1,
        |e| e.header.base[63] ^= 1,
        |e| e.body.push(0),
    ];
    for change in changes {
        let mut changed = good.clone();
        change(&mut changed);
        assert!(changed.verify(key.public()).is_err());
    }
    let second = Envelope::sign(Header { sender: 2, ..header }, vec![], &key).unwrap();
    assert!(transcript_hash([&good, &second]).is_ok());
    assert!(transcript_hash([&second, &good]).is_err());
    assert!(transcript_hash([&good, &good]).is_err());
}

/// REQ-DKG-011 to 013, 028, 029
#[test]
fn a_sealed_share_opens_only_on_its_own_route() {
    use secrecy::ExposeSecret;
    let (key, other) = (KemKey::generate().unwrap(), KemKey::generate().unwrap());
    let (session, wrong): (SessionId, SessionId) = ([1; 32], [2; 32]);
    let route = Route { session: &session, sender: 1, receiver: 2 };
    let share = smpc_crypto::random_secret().unwrap();
    let sealed = seal_share(key.public(), route, &share).unwrap();
    assert_eq!(key.open_share(route, &sealed).unwrap().expose_secret(), share.expose_secret());
    assert!(other.open_share(route, &sealed).is_err());
    for route in
        [Route { session: &wrong, ..route }, Route { sender: 3, ..route }, Route { receiver: 1, ..route }]
    {
        assert!(key.open_share(route, &sealed).is_err());
    }
    for at in (0..sealed.len()).step_by(37).chain([sealed.len() - 1]) {
        let mut changed = sealed.clone();
        changed[at] ^= 1;
        assert!(key.open_share(route, &changed).is_err(), "byte {at}");
    }
    let mut zero = sealed;
    zero[..32].fill(0);
    assert!(key.open_share(route, &zero).is_err());
    let mut weak = key.public().clone();
    weak.x25519 = [0; 32];
    assert!(seal_share(&weak, route, &share).is_err());
}

/// REQ-CRYP-017, 018, REQ-SIGN-022, 023, 028, REQ-TOOL-001, REQ-TEST-031
#[test]
fn offline_verification_covers_every_suite_and_every_field() {
    let (t, n) = (2, 3);
    let keys: BTreeMap<u16, PqKey> = (1..=n).map(|id| (id, PqKey::generate().unwrap())).collect();
    let shares = run_dkg(Purpose::Create, t, n, None);
    for suite in Suite::ALL {
        let frost_part = suite.has_frost().then(|| shares[&1].public.clone());
        let pq_part = if suite.has_pq() {
            keys.iter().map(|(id, key)| (*id, key.public())).collect()
        } else {
            BTreeMap::new()
        };
        let public = GroupPublic::new(suite, t, n, frost_part, pq_part).unwrap();
        let group_key = public.group_key();
        let same = GroupPublic::from_parts(suite, t, n, &group_key, &public.verifying_shares()).unwrap();
        assert_eq!(same, public);

        let session = [9; 32];
        let payload = signing_payload(suite, "key", b"digest", &session);
        let ed25519 = suite.has_frost().then(|| sign(&shares, &[1, 3], &payload, None).unwrap());
        let signatures = [1, 3].map(|id| (id, keys[&id].sign(&payload).unwrap())).into();
        let signature = group::encode_signature(suite, t, &session, ed25519.as_ref(), &signatures);
        let signers = if suite.has_pq() { vec![1, 3] } else { vec![] };
        assert_eq!(group::verify_signature(suite, &group_key, "key", b"digest", &signature), Ok(signers));

        let accepts = |group_key: &[u8], key_id: &str, digest: &[u8], signature: &[u8]| {
            group::verify_signature(suite, group_key, key_id, digest, signature).is_ok()
        };
        assert!(!accepts(&group_key, "key", b"digesT", &signature));
        assert_eq!(accepts(&group_key, "kex", b"digest", &signature), suite == Suite::Frost);
        for at in (0..signature.len()).step_by(53).chain([signature.len() - 1]) {
            let mut changed = signature.clone();
            changed[at] ^= 1;
            assert!(!accepts(&group_key, "key", b"digest", &changed), "{suite} signature byte {at}");
        }
        assert!(!accepts(&group_key, "key", b"digest", &signature[..signature.len() - 1]));
        assert!(!accepts(&group_key, "key", b"digest", &[signature.clone(), vec![0]].concat()));
        assert!(!accepts(&[group_key.clone(), vec![0]].concat(), "key", b"digest", &signature));
        let mut changed = group_key;
        changed[1] ^= 1;
        assert!(!accepts(&changed, "key", b"digest", &signature));
        for other in Suite::ALL.into_iter().filter(|other| *other != suite) {
            assert!(
                group::verify_signature(other, &public.group_key(), "key", b"digest", &signature).is_err()
            );
        }
        if suite == Suite::PqQuorum {
            let one = |ids: [u16; 2]| {
                let mut out = 2_u16.to_be_bytes().to_vec();
                for id in ids {
                    out.extend(id.to_be_bytes());
                    out.extend(keys[&id].sign(&payload).unwrap());
                }
                out
            };
            assert!(accepts(&public.group_key(), "key", b"digest", &one([1, 2])));
            assert!(!accepts(&public.group_key(), "key", b"digest", &one([1, 1])));
            assert!(!accepts(&public.group_key(), "key", b"digest", &one([2, 1])));
        }
    }
}

#[test]
fn two_participants_cannot_share_one_ml_dsa_key() {
    let key = |byte: u8| vec![byte; 1952];
    let group = |keys: [Vec<u8>; 3]| {
        GroupPublic::new(Suite::PqQuorum, 2, 3, None, (1..).zip(keys).collect::<BTreeMap<u16, _>>()).is_ok()
    };
    assert!(group([key(1), key(2), key(3)]));
    assert!(!group([key(1), key(2), key(1)]));
}

#[test]
fn round_1_bodies_have_one_encoding() {
    let kem = KemKey::generate().unwrap().public().clone();
    let body = Round1Body {
        commitments: vec![[1; 32], [2; 32]],
        proof: Some([3; 64]),
        kem: Some(kem),
        pq_public: Some(vec![4; 1952]),
    };
    for body in [body, Round1Body::default()] {
        let bytes = body.encode();
        assert_eq!(Round1Body::decode(&bytes).unwrap(), body);
        assert!(Round1Body::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(Round1Body::decode(&[bytes, vec![0]].concat()).is_err());
    }
}
