//! Checks between libraries that share no code, and random hostile input.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
//! REQ-LANG-016, REQ-CRYP-004, 008 to 011, 019, REQ-AUTH-002, 005 to 007, 011 to 013, 027 to 030

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use ml_kem::{Decapsulate, EncapsulationKey768, KeyExport, ml_kem_768};
use proptest::prelude::*;
use secrecy::ExposeSecret;
use serde_json::{Map, Value, json};
use smpc_crypto::{
    Suite, encoding, envelope, group,
    identity::{DualSignature, IdentityKey},
    json as strict, point, pq,
    token::{self, Algorithm, ApprovalPolicy, Approver, ApproverKey, Clock, RateLimit, Request, TokenError},
};

#[test]
fn three_ml_dsa_libraries_agree_in_both_directions() {
    use ml_dsa::{MlDsa65, SigningKey, VerifyingKey};
    for round in 0..8_u8 {
        let (seed, message) = ([round; 32], [round, 1, 2]);
        let ours = pq::PqKey::from_seed(&seed).unwrap();
        let (fips_public, fips_key) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let rust_key = SigningKey::<MlDsa65>::from_seed(&seed.into());
        let rust_public = rust_key.expanded_key().verifying_key();
        assert_eq!(ours.public(), fips_public.clone().into_bytes());
        assert_eq!(ours.public(), rust_public.encode().to_vec());

        let signature = ours.sign(&message).unwrap();
        assert!(fips_public.verify(&message, &signature.clone().try_into().unwrap(), b""));
        let decoded =
            ml_dsa::Signature::<MlDsa65>::decode(&signature.as_slice().try_into().unwrap()).unwrap();
        assert!(
            VerifyingKey::<MlDsa65>::decode(&rust_public.encode())
                .verify_with_context(&message, b"", &decoded)
        );
        assert_ne!(ours.sign(&message).unwrap(), signature, "signing must be hedged");

        let foreign = fips_key.try_sign_with_seed(&[7; 32], &message, b"").unwrap();
        assert!(pq::verify(&ours.public(), &message, &foreign).is_ok());
        let foreign = rust_key.expanded_key().sign_deterministic(&message, b"").unwrap().encode();
        assert!(pq::verify(&ours.public(), &message, &foreign).is_ok());
        let other_context = rust_key.expanded_key().sign_deterministic(&message, b"x").unwrap().encode();
        assert!(pq::verify(&ours.public(), &message, &other_context).is_err());
    }
}

#[test]
fn two_ml_kem_libraries_agree_in_both_directions() {
    for round in 0..8_u8 {
        let rust_key = ml_kem_768::DecapsulationKey::from_seed([round; 64].into());
        let public = EncapsulationKey::new(&ML_KEM_768, &rust_key.encapsulation_key().to_bytes()).unwrap();
        let (ciphertext, secret) = public.encapsulate().unwrap();
        assert_eq!(rust_key.decapsulate_slice(ciphertext.as_ref()).unwrap().as_slice(), secret.as_ref());

        let aws_key = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let aws_public = aws_key.encapsulation_key().unwrap();
        let bytes = aws_public.key_bytes().unwrap();
        let public = EncapsulationKey768::new(bytes.as_ref().try_into().unwrap()).unwrap();
        let (ciphertext, secret) = public.encapsulate_deterministic(&[round; 32].into());
        let same = aws_key.decapsulate(Ciphertext::from(ciphertext.as_slice())).unwrap();
        assert_eq!(same.as_ref(), secret.as_slice());
    }
}

#[test]
fn bad_ed25519_points_are_rejected() {
    let good = IdentityKey::generate().unwrap().public().ed25519;
    assert!(point::check_point(&good).is_ok());
    let hex = |text| encoding::array_from_hex::<32>(text).unwrap();
    for bad in [
        // The identity element, in its canonical and its two other encodings.
        hex("0100000000000000000000000000000000000000000000000000000000000000"),
        hex("0100000000000000000000000000000000000000000000000000000000000080"),
        hex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        // Points of order 2, 4, and 8.
        hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex("0000000000000000000000000000000000000000000000000000000000000000"),
        hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        // Not a point.
        hex("0200000000000000000000000000000000000000000000000000000000000000"),
    ] {
        assert!(point::check_point(&bad).is_err());
    }
    assert!(point::check_point(&good[..31]).is_err());
}

struct Setup {
    policy: ApprovalPolicy,
    classical: ApproverKey,
    quantum: ApproverKey,
}

const NOW: u64 = 1_800_000_000;
const CLOCK: Clock = Clock { now: NOW, restored_at: None };

fn setup() -> Setup {
    let [classical, quantum] =
        [Algorithm::Ed25519, Algorithm::MlDsa65].map(|kind| ApproverKey::generate(kind).unwrap());
    let policy = ApprovalPolicy {
        required: 1,
        max_lifetime: 86400,
        rate_limit: None,
        audience: "smpc-test".into(),
        approvers: vec![
            Approver::new("alice", Algorithm::Ed25519, &classical.public()).unwrap(),
            Approver::new("bob", Algorithm::MlDsa65, &quantum.public()).unwrap(),
        ],
    };
    policy.check().unwrap();
    Setup { policy, classical, quantum }
}

fn claims(iss: &str, suite: Suite) -> Map<String, Value> {
    let value = json!({"iss": iss, "aud": "smpc-test", "jti": "1", "iat": NOW - 5, "exp": NOW + 60,
        "key_id": "key", "suite_id": suite.id(), "digest": "0a0b"});
    value.as_object().unwrap().clone()
}

impl Setup {
    fn check(&self, suite: Suite, clock: Clock, token: &str) -> Result<token::Approval, TokenError> {
        token::verify(&self.policy, Request { key_id: "key", suite, digest: &[10, 11] }, clock, token)
    }

    fn issue(&self, quantum: bool, claims: &Map<String, Value>) -> String {
        if quantum { &self.quantum } else { &self.classical }.issue(claims).unwrap()
    }
}

#[test]
fn each_token_rule_has_a_passing_and_a_failing_case() {
    let setup = setup();
    let good = claims("alice", Suite::Frost);
    let try_claims =
        |claims: &Map<String, Value>| setup.check(Suite::Frost, CLOCK, &setup.issue(false, claims));
    assert_eq!(try_claims(&good).unwrap().jti, "1");
    let with = |name: &str, value: Value| {
        let mut changed = good.clone();
        changed.insert(name.into(), value);
        try_claims(&changed)
    };
    for (name, value, reason) in [
        ("iss", json!("carol"), "iss"),
        ("aud", json!("smpc-prod"), "aud"),
        ("jti", json!(""), "jti"),
        ("jti", json!("x".repeat(129)), "jti"),
        ("key_id", json!("kez"), "key_id"),
        ("suite_id", json!(Suite::Hybrid.id()), "suite_id"),
        ("digest", json!("0a0c"), "digest"),
        ("digest", json!("0A0B"), "digest"),
        ("exp", json!(NOW), "exp"),
        ("exp", json!(NOW + 86401), "lifetime"),
        ("exp", json!(NOW - 5 + 86401), "lifetime"),
        ("exp", json!(u64::MAX), "lifetime"),
        ("exp", json!(1e30), "missing claim"),
        ("iat", json!(NOW + 61), "iat"),
        ("iat", json!("5"), "missing claim"),
    ] {
        assert_eq!(with(name, value.clone()), Err(TokenError::Invalid(reason)), "{name} {value}");
    }
    for (name, value) in [
        ("jti", json!("x".repeat(128))),
        ("exp", json!(NOW + 1)),
        ("exp", json!(NOW - 5 + 86400)),
        ("iat", json!(NOW + 59)),
        ("extra", json!({"any": [1, 2]})),
    ] {
        assert!(with(name, value.clone()).is_ok(), "{name} {value}");
    }
    for name in ["iss", "aud", "jti", "iat", "exp", "key_id", "suite_id", "digest"] {
        let mut changed = good.clone();
        changed.remove(name);
        assert_eq!(try_claims(&changed), Err(TokenError::Invalid("missing claim")), "{name}");
    }
    let restored = |at| Clock { now: NOW, restored_at: Some(at) };
    // REQ-BKP-007: the token is from 5 seconds ago, and the clock of its approver could be 60 seconds ahead.
    let token = setup.issue(false, &good);
    assert!(setup.check(Suite::Frost, restored(NOW - 66), &token).is_ok());
    for later in [65, 60, 6, 5, 0] {
        let early = setup.check(Suite::Frost, restored(NOW - later), &token);
        assert_eq!(early, Err(TokenError::Invalid("iat before restore")), "{later}");
    }
    // REQ-AUTH-033
    let timed = |iat: u64, exp: u64| {
        let mut changed = good.clone();
        changed.insert("iat".into(), json!(iat));
        changed.insert("exp".into(), json!(exp));
        try_claims(&changed)
    };
    assert!(timed(NOW + 50, NOW + 51).is_ok());
    assert!(timed(NOW + 60, NOW + 86400).is_ok());
    for (iat, exp) in [(NOW + 50, NOW + 50), (NOW + 50, NOW + 20), (0, NOW + 1), (NOW - 86400, NOW + 1)] {
        assert_eq!(timed(iat, exp), Err(TokenError::Invalid("lifetime")), "{iat} {exp}");
    }
}

#[test]
fn token_algorithms_are_pinned() {
    let setup = setup();
    let quantum = setup.issue(true, &claims("bob", Suite::Hybrid));
    assert!(setup.check(Suite::Hybrid, CLOCK, &quantum).is_ok());
    let classical = setup.issue(false, &claims("alice", Suite::Hybrid));
    assert_eq!(setup.check(Suite::Hybrid, CLOCK, &classical), Err(TokenError::ClassicalDisallowed));
    // Alice's key signs, but the token names Bob, whose pinned algorithm differs.
    let crossed = setup.issue(false, &claims("bob", Suite::Frost));
    assert_eq!(setup.check(Suite::Frost, CLOCK, &crossed), Err(TokenError::Invalid("alg")));

    let body = token::base64url_encode(&serde_json::to_vec(&claims("alice", Suite::Frost)).unwrap());
    let raw = IdentityKey::from_seeds(setup.classical.seed().expose_secret(), &[0; 32]).unwrap();
    let with_header = |header: &str| {
        let signed = format!("{}.{body}", token::base64url_encode(header.as_bytes()));
        let signature = raw.sign(signed.as_bytes()).unwrap().ed25519;
        setup.check(Suite::Frost, CLOCK, &format!("{signed}.{}", token::base64url_encode(&signature)))
    };
    assert!(with_header(r#"{"alg":"EdDSA"}"#).is_ok());
    assert!(with_header(r#"{"alg":"Ed25519","typ":"JWT","kid":"x"}"#).is_ok());
    for bad in [
        r#"{"alg":"none"}"#,
        r#"{"alg":"HS256"}"#,
        r#"{"alg":"ed25519"}"#,
        r#"{"typ":"JWT"}"#,
        r#"{"alg":"EdDSA","crit":["b64"],"b64":false}"#,
        r#"{"alg":"none","alg":"EdDSA"}"#,
        r#"["EdDSA"]"#,
    ] {
        assert!(with_header(bad).is_err(), "{bad}");
    }
}

#[test]
fn token_text_has_one_form() {
    let setup = setup();
    let token = setup.issue(false, &claims("alice", Suite::Frost));
    let check = |text: &str| setup.check(Suite::Frost, CLOCK, text).is_ok();
    assert!(check(&token));
    for bad in [
        format!("{token}="),
        format!("{token}."),
        format!(" {token}"),
        token.replace('.', ".."),
        token.replacen('.', "", 1),
    ] {
        assert!(!check(&bad));
    }
    // The last character of a 64-byte signature has 4 spare bits.
    let last = token.chars().last().unwrap();
    let twin = char::from(u8::try_from(last).unwrap() + 1);
    assert!(!check(&format!("{}{twin}", &token[..token.len() - 1])));
    for length in 0..70 {
        let bytes: Vec<u8> = (0..length).map(|at: u8| at.wrapping_mul(37) ^ 0x5a).collect();
        assert_eq!(token::base64url_decode(&token::base64url_encode(&bytes)).unwrap(), bytes);
    }
    assert!(token::base64url_decode("A").is_err() && token::base64url_decode("AB").is_err());
    assert!(token::base64url_decode("AA").is_ok() && token::base64url_decode("+/").is_err());
}

/// REQ-AUTH-024, REQ-AUTH-025
#[test]
fn approval_policies_are_checked() {
    let good = setup().policy;
    let check = |change: &dyn Fn(&mut ApprovalPolicy)| {
        let mut policy = good.clone();
        change(&mut policy);
        policy.check().is_ok()
    };
    assert!(check(&|p| p.required = 2));
    assert!(check(&|p| p.rate_limit = Some(RateLimit { count: 1, window_seconds: 1 })));
    assert!(!check(&|p| p.required = 0));
    assert!(!check(&|p| p.required = 3));
    assert!(!check(&|p| p.max_lifetime = 0));
    assert!(!check(&|p| p.audience.clear()));
    assert!(!check(&|p| p.rate_limit = Some(RateLimit { count: 0, window_seconds: 1 })));
    assert!(!check(&|p| p.approvers.reverse()));
    assert!(!check(&|p| p.approvers[1] = p.approvers[0].clone()));
    assert!(!check(&|p| p.approvers[1] = Approver { iss: "zoe".into(), ..p.approvers[0].clone() }));
    let hash = good.hash();
    for change in [
        &(|p: &mut ApprovalPolicy| p.required = 2) as &dyn Fn(&mut ApprovalPolicy),
        &|p| p.max_lifetime += 1,
        &|p| p.audience.push('x'),
        &|p| p.rate_limit = Some(RateLimit { count: 1, window_seconds: 1 }),
        &|p| drop(p.approvers.pop()),
    ] {
        let mut policy = good.clone();
        change(&mut policy);
        assert_ne!(policy.hash(), hash);
    }
}

#[test]
fn repeated_json_names_are_rejected_at_every_level() {
    assert!(strict::parse_object(br#"{"a":1,"b":{"a":[{"a":2}]}}"#).is_ok());
    for bad in [
        &br#"{"a":1,"a":1}"#[..],
        br#"{"b":{"a":1,"a":2}}"#,
        br#"[{"a":1,"a":2}]"#,
        br#"{"a":1} x"#,
        b"1",
        b"",
    ] {
        assert!(strict::parse_object(bad).is_err());
    }
}

/// REQ-ARCH-014
#[test]
fn key_ids_and_hexadecimal_text_are_strict() {
    for good in ["a", "0", "a-b_c", &"a".repeat(64)] {
        assert!(encoding::valid_key_id(good), "{good}");
    }
    for bad in ["", "-a", "_a", "A", "a.b", "a/b", "a b", "\u{e4}", &"a".repeat(65)] {
        assert!(!encoding::valid_key_id(bad), "{bad}");
    }
    assert_eq!(encoding::from_hex("00ff").unwrap(), [0, 255]);
    for bad in ["0", "0F", "0g", "0x00", " 00"] {
        assert!(encoding::from_hex(bad).is_err(), "{bad}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400), text in ".{0,200}") {
        let signature = DualSignature { ed25519: [0; 64], ml_dsa_65: vec![] };
        let tagged = [b"THESMPC-v1.1-envelope".as_slice(), &bytes].concat();
        for input in [&bytes, &tagged] {
            if let Ok(decoded) = envelope::Envelope::decode(input, signature.clone()) {
                prop_assert_eq!(&decoded.signed_bytes(), input);
            }
        }
        if let Ok(body) = envelope::Round1Body::decode(&bytes) { prop_assert_eq!(body.encode(), bytes.clone()); }
        if let Ok(body) = envelope::StateBody::decode(&bytes) { prop_assert_eq!(body.encode(), bytes.clone()); }
        if let Ok(body) = envelope::ReceiptBody::decode(&bytes) { prop_assert_eq!(body.encode(), bytes.clone()); }
        if let Ok(body) = envelope::StatusBody::decode(&bytes) { prop_assert_eq!(body.encode(), bytes.clone()); }
        if let Ok(body) = envelope::AuditHeadBody::decode(&bytes) { prop_assert_eq!(body.encode(), bytes.clone()); }
        if let Ok(body) = envelope::ComplaintBody::decode(&bytes) { prop_assert_eq!(body.encode(), bytes.clone()); }
        for suite in Suite::ALL {
            prop_assert!(group::verify_signature(suite, &bytes, "key", b"m", &bytes).is_err());
            let _ = group::GroupPublic::from_parts(suite, 2, 2, &bytes, &[(1, bytes.clone()), (2, bytes.clone())].into());
        }
        let _ = strict::parse(&bytes);
        if let Ok(decoded) = token::base64url_decode(&text) { prop_assert_eq!(token::base64url_encode(&decoded), text.clone()); }
        if let Ok(decoded) = encoding::from_hex(&text) { prop_assert_eq!(encoding::to_hex(&decoded), text); }
    }
}
