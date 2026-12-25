//! Official test vectors, assigned to the libraries as `SPEC.md` Section 13.4 states.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
//! REQ-TEST-002, REQ-CRYP-012, REQ-SEC-021

use aws_lc_rs::{
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
    signature::{ML_DSA_65, UnparsedPublicKey},
};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Signer},
};
use ml_kem::{B32, EncapsulationKey768, KeyExport, ml_kem_768};
use serde_json::Value;
use smpc_crypto::{
    encoding::{from_hex, to_hex},
    kdf, pq,
};

fn load(name: &str) -> Vec<(Value, Value)> {
    let path = format!("{}/../../tests/vectors/acvp-{name}.json", env!("CARGO_MANIFEST_DIR"));
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let groups = file["testGroups"].as_array().unwrap().clone();
    groups
        .iter()
        .flat_map(|group| group["tests"].as_array().unwrap().iter().map(|test| (group.clone(), test.clone())))
        .collect()
}

fn bytes(test: &Value, name: &str) -> Vec<u8> {
    from_hex(&test[name].as_str().unwrap().to_lowercase()).unwrap()
}

fn fixed<const N: usize>(test: &Value, name: &str) -> [u8; N] {
    bytes(test, name).try_into().unwrap()
}

/// Verifies with AWS-LC, including a context string that THESMPC itself never uses.
fn aws_verify(public: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let parsed = UnparsedPublicKey::new(&ML_DSA_65, public).parse().unwrap();
    aws_lc_rs::signature::PqdsaVerifier::try_from(&parsed)
        .unwrap()
        .verify_with_context(message, context, signature)
        .is_ok()
}

#[test]
fn ml_dsa_key_generation_on_aws_lc() {
    let tests = load("ML-DSA-keyGen-FIPS204");
    assert_eq!(tests.len(), 15);
    for (_, test) in &tests {
        assert_eq!(pq::PqKey::from_seed(&bytes(test, "seed")).unwrap().public(), bytes(test, "pk"));
    }
}

#[test]
fn ml_dsa_verification_on_aws_lc() {
    let tests = load("ML-DSA-sigVer-FIPS204");
    let (mut accepted, mut empty) = (0, 0);
    for (_, test) in &tests {
        let (public, message, signature) =
            (bytes(test, "pk"), bytes(test, "message"), bytes(test, "signature"));
        let context = bytes(test, "context");
        let expected = test["testPassed"].as_bool().unwrap();
        assert_eq!(aws_verify(&public, &message, &context, &signature), expected, "tcId {}", test["tcId"]);
        if context.is_empty() {
            assert_eq!(pq::verify(&public, &message, &signature).is_ok(), expected);
            empty += 1;
        }
        accepted += usize::from(expected);
    }
    assert!(accepted > 0 && accepted < tests.len() && empty > 0);
}

/// AWS-LC always adds its own random value, so `fips204` creates these signatures and AWS-LC verifies them.
#[test]
fn ml_dsa_signature_generation_on_fips204() {
    let tests = load("ML-DSA-sigGen-FIPS204");
    assert_eq!(tests.len(), 30);
    for (group, test) in &tests {
        let key = ml_dsa_65::PrivateKey::try_from_bytes(fixed(test, "sk")).unwrap();
        let random = if group["deterministic"] == true { [0; 32] } else { fixed(test, "rnd") };
        let (message, context) = (bytes(test, "message"), bytes(test, "context"));
        let signature = key.try_sign_with_seed(&random, &message, &context).unwrap();
        assert_eq!(signature.to_vec(), bytes(test, "signature"), "tcId {}", test["tcId"]);
        assert!(aws_verify(&bytes(test, "pk"), &message, &context, &signature));
    }
}

#[test]
fn ml_kem_key_generation_on_ml_kem() {
    for (_, test) in &load("ML-KEM-keyGen-FIPS203") {
        let seed = [bytes(test, "d"), bytes(test, "z")].concat();
        let key = ml_kem_768::DecapsulationKey::from_seed(seed.as_slice().try_into().unwrap());
        assert_eq!(key.encapsulation_key().to_bytes().to_vec(), bytes(test, "ek"));
        // AWS-LC accepts the expanded key and derives the same public key.
        let same = DecapsulationKey::new(&ML_KEM_768, &bytes(test, "dk")).unwrap();
        let public = same.key_bytes().unwrap();
        assert_eq!(public.as_ref(), bytes(test, "dk"));
    }
}

#[test]
fn ml_kem_encapsulation_and_decapsulation() {
    let mut seen = [0; 4];
    for (group, test) in &load("ML-KEM-encapDecap-FIPS203") {
        let key = || DecapsulationKey::new(&ML_KEM_768, &bytes(test, "dk"));
        match group["function"].as_str().unwrap() {
            "encapsulation" => {
                let public =
                    EncapsulationKey768::new(bytes(test, "ek").as_slice().try_into().unwrap()).unwrap();
                let random: B32 = bytes(test, "m").as_slice().try_into().unwrap();
                let (ciphertext, secret) = public.encapsulate_deterministic(&random);
                assert_eq!((ciphertext.to_vec(), secret.to_vec()), (bytes(test, "c"), bytes(test, "k")));
                let ciphertext = bytes(test, "c");
                let same = key().unwrap().decapsulate(Ciphertext::from(ciphertext.as_slice())).unwrap();
                assert_eq!(same.as_ref(), bytes(test, "k"));
                seen[0] += 1;
            }
            "decapsulation" => {
                let ciphertext = bytes(test, "c");
                let secret = key().unwrap().decapsulate(Ciphertext::from(ciphertext.as_slice())).unwrap();
                assert_eq!(secret.as_ref(), bytes(test, "k"), "tcId {}", test["tcId"]);
                seen[1] += 1;
            }
            // AWS-LC checks an imported key at its first use. THESMPC never imports such a key.
            "decapsulationKeyCheck" => {
                let public = EncapsulationKey::new(&ML_KEM_768, &bytes(test, "ek")).unwrap();
                let accepted = key().unwrap().decapsulate(public.encapsulate().unwrap().0).is_ok();
                assert_eq!(accepted, test["testPassed"].as_bool().unwrap(), "tcId {}", test["tcId"]);
                seen[2] += 1;
            }
            "encapsulationKeyCheck" => {
                let accepted = EncapsulationKey::new(&ML_KEM_768, &bytes(test, "ek"))
                    .is_ok_and(|public| public.encapsulate().is_ok());
                assert_eq!(accepted, test["testPassed"].as_bool().unwrap(), "tcId {}", test["tcId"]);
                seen[3] += 1;
            }
            other => panic!("unknown function {other}"),
        }
    }
    assert!(seen.iter().all(|count| *count > 0), "{seen:?}");
}

/// RFC 9106 Section 5.3. The vector uses other parameters than THESMPC, so it runs on the library.
#[test]
fn argon2id_rfc_9106() {
    let params = argon2::ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(argon2::AssociatedData::new(&[4; 12]).unwrap())
        .build()
        .unwrap();
    let argon =
        argon2::Argon2::new_with_secret(&[3; 8], argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut tag = [0; 32];
    argon.unwrap().hash_password_into(&[1; 32], &[2; 16], &mut tag).unwrap();
    assert_eq!(to_hex(&tag), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
}

/// The expected value comes from `openssl kdf ... ARGON2ID` of OpenSSL 3.5.10 with the same parameters.
#[test]
fn argon2id_matches_openssl() {
    use secrecy::ExposeSecret;
    let salt = std::array::from_fn(|at| u8::try_from(at).unwrap());
    let key = kdf::derive_key(b"correct horse battery staple", &salt).unwrap();
    assert_eq!(
        to_hex(key.expose_secret()),
        "853b272a44db1421c02962669a55eb0994f3cab385ed1c4c79253eee19bab49e"
    );
}
