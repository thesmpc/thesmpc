//! RFC 9591 Section E.1 through this wrapper. The vector file is a copy of the RFC text.

use super::*;
use crate::encoding::{array_from_hex, from_hex, to_hex};

type Scalar = <Ed25519ScalarField as Field>::Scalar;

struct Replay(Vec<u8>);

impl CryptoRng for Replay {}

impl RngCore for Replay {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }

    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0.drain(..out.len()).collect::<Vec<_>>());
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), frost_ed25519::rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}

/// REQ-TEST-001, REQ-SIGN-005: the production path differs only in its random generator, which is `OsRng`.
#[test]
fn rfc_9591_section_e1() {
    let file = include_str!("../../../tests/vectors/rfc9591-e1.json");
    let vector: serde_json::Value = serde_json::from_str(file).unwrap();
    let text = |name: &str| vector[name].as_str().unwrap().to_owned();
    let bytes = |name: &str| from_hex(&text(name)).unwrap();
    let message = bytes("message");

    let secret = |id: u16| secret_from(&bytes(&format!("P{id} participant_share"))).unwrap();
    let verifying = |id: u16| {
        let share = SigningShare::deserialize(secret(id).expose_secret()).unwrap();
        VerifyingShare::from(share).serialize().unwrap().try_into().unwrap()
    };
    let public = FrostPublic {
        t: 2,
        group: array_from_hex(&text("group_public_key")).unwrap(),
        shares: (1..=3).map(|id| (id, verifying(id))).collect(),
    };
    let share = |id| KeyShare::new(id, secret(id), public.clone()).unwrap();

    let mut pairs: Vec<_> = [1, 3]
        .map(|id| {
            let random =
                [format!("P{id} hiding_nonce_randomness"), format!("P{id} binding_nonce_randomness")];
            let mut rng = Replay(random.iter().flat_map(|name| bytes(name)).collect());
            let pair = NoncePair::generate_with(&share(id), &mut rng).unwrap();
            assert_eq!(to_hex(&pair.nonces.hiding().serialize()), text(&format!("P{id} hiding_nonce")));
            assert_eq!(to_hex(&pair.nonces.binding().serialize()), text(&format!("P{id} binding_nonce")));
            assert_eq!(to_hex(&pair.commit.hiding), text(&format!("P{id} hiding_nonce_commitment")));
            assert_eq!(to_hex(&pair.commit.binding), text(&format!("P{id} binding_nonce_commitment")));
            pair
        })
        .into();
    let commits: Vec<_> = pairs.iter().map(NoncePair::commit).collect();
    let shares: BTreeMap<_, _> = [3, 1]
        .map(|id| {
            let signed = sign_share(pairs.pop().unwrap(), &share(id), &commits, &message).unwrap();
            assert_eq!(to_hex(&signed), text(&format!("P{id} sig_share")));
            (id, signed)
        })
        .into();
    assert_eq!(to_hex(&aggregate(&public, &commits, &shares, &message).unwrap()), text("sig"));
}

/// Creates the Round 1 values of one of two participants from a chosen polynomial.
fn chosen(id: u16, constant: Scalar) -> (Round1Secret, Round1Public) {
    let wide = |scalar: Scalar| [Ed25519ScalarField::serialize(&scalar), [0; 32]].concat();
    // The constant term, the other coefficient, and the nonce of the proof.
    let mut rng = Replay([constant, Scalar::from(7u8), Scalar::from(9u8)].map(wide).concat());
    let (inner, package) = part1(identifier(id).unwrap(), 2, 2, &mut rng).unwrap();
    let commitments = package.commitment().serialize().unwrap();
    let commitments = commitments.into_iter().map(|point| point.try_into().unwrap()).collect();
    let placeholder = *package.proof_of_knowledge();
    let proof = Some(fixed(placeholder.serialize()).unwrap());
    let secret = Round1Secret { purpose: Purpose::Create, id, size: (2, 2), inner, placeholder };
    (secret, Round1Public { commitments, proof })
}

/// REQ-DKG-019: two constant terms that cancel each other give the identity element.
#[test]
fn a_group_key_is_never_the_identity() {
    let five = Scalar::from(5u8);
    for (second, works) in [(-five, false), (-five + Scalar::ONE, true)] {
        let (one, two) = (chosen(1, five), chosen(2, second));
        let (secret_1, mut to_2) = dkg_round2(one.0, &BTreeMap::from([(2, two.1)])).unwrap();
        let (secret_2, mut to_1) = dkg_round2(two.0, &BTreeMap::from([(1, one.1)])).unwrap();
        let share_1 = BTreeMap::from([(2, to_1.remove(&1).unwrap())]);
        let share_2 = BTreeMap::from([(1, to_2.remove(&2).unwrap())]);
        assert_eq!(dkg_finalize(&secret_1, &share_1, None).is_ok(), works);
        assert_eq!(dkg_finalize(&secret_2, &share_2, None).is_ok(), works);
    }
}

/// REQ-SIGN-020: `sign_share` consumes the nonce pair, and a type with this trait is overwritten when it ends.
#[test]
fn secrets_of_the_library_are_overwritten() {
    const fn overwritten<T: zeroize::ZeroizeOnDrop>() {}
    overwritten::<SigningNonces>();
    overwritten::<KeyPackage>();
    overwritten::<dkg::round1::SecretPackage>();
    overwritten::<dkg::round2::SecretPackage>();
}

/// REQ-DKG-040
#[test]
fn a_key_share_matches_its_verifying_share() {
    let secret = |value: u8| secret_from(&Ed25519ScalarField::serialize(&Scalar::from(value))).unwrap();
    let verifying = |value: u8| {
        let share = SigningShare::deserialize(secret(value).expose_secret()).unwrap();
        VerifyingShare::from(share).serialize().unwrap().try_into().unwrap()
    };
    let shares = BTreeMap::from([(1, verifying(5)), (2, verifying(6))]);
    let public = FrostPublic { t: 2, group: verifying(4), shares };
    assert!(KeyShare::new(1, secret(5), public.clone()).is_ok());
    assert!(KeyShare::new(1, secret(6), public.clone()).is_err());
    assert!(KeyShare::new(3, secret(5), public).is_err());
}
