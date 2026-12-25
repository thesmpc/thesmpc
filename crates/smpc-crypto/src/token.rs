//! Approval tokens: compact JWS with a pinned algorithm for each approver.

use crate::{
    CryptoError, Hash, Secret32, Suite, encoding::Writer, encoding::to_hex, json, point, pq, random_secret,
    secret_from, sha512,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use secrecy::ExposeSecret;
use serde_json::{Map, Value};

const APPROVALS_TAG: &[u8] = b"THESMPC-v1.1-approvals";
/// The largest number of tokens in one signing request.
pub const MAX_TOKENS: usize = 8;
/// The largest number of seconds that `iat` can be ahead of the local clock.
pub const MAX_CLOCK_SKEW: u64 = 60;
const MAX_NAME_LEN: usize = 128;

impl std::str::FromStr for Algorithm {
    type Err = CryptoError;

    fn from_str(name: &str) -> Result<Self, CryptoError> {
        let known = [Self::Ed25519, Self::MlDsa65].into_iter().find(|algorithm| algorithm.accepts(name));
        known.ok_or(CryptoError::Encoding("unknown approver algorithm"))
    }
}

/// The algorithm that is pinned for one approver key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Ed25519,
    MlDsa65,
}

impl Algorithm {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }

    fn accepts(self, header: &str) -> bool {
        match self {
            Self::Ed25519 => matches!(header, "EdDSA" | "Ed25519"),
            Self::MlDsa65 => header == "ML-DSA-65",
        }
    }
}

/// One pinned approver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approver {
    pub iss: String,
    pub algorithm: Algorithm,
    pub public: Vec<u8>,
}

impl Approver {
    pub fn new(iss: &str, algorithm: Algorithm, public: &[u8]) -> Result<Self, CryptoError> {
        if iss.is_empty() || iss.len() > MAX_NAME_LEN {
            return Err(CryptoError::Encoding("an approver name has 1 to 128 bytes"));
        }
        match algorithm {
            Algorithm::Ed25519 => point::check_point(public).map(drop)?,
            Algorithm::MlDsa65 => pq::check_public(public)?,
        }
        Ok(Self { iss: iss.to_owned(), algorithm, public: public.to_vec() })
    }
}

/// A limit on the number of signatures in one time window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimit {
    pub count: u32,
    pub window_seconds: u32,
}

/// The policy fields that decide which tokens authorize a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalPolicy {
    pub required: u16,
    pub max_lifetime: u64,
    pub rate_limit: Option<RateLimit>,
    pub audience: String,
    /// The approvers in ascending order of `iss`.
    pub approvers: Vec<Approver>,
}

impl ApprovalPolicy {
    /// Checks the required count, and that no two approvers share a name or a key.
    pub fn check(&self) -> Result<(), CryptoError> {
        let count = usize::from(self.required);
        if count == 0 || count > MAX_TOKENS || count > self.approvers.len() {
            return Err(CryptoError::Protocol("the required approval count is out of range"));
        }
        if !self.approvers.is_sorted_by(|left, right| left.iss < right.iss) {
            return Err(CryptoError::Protocol("the approver names are not unique and ascending"));
        }
        let mut keys: Vec<_> = self.approvers.iter().map(|approver| &approver.public).collect();
        keys.sort_unstable();
        if !keys.is_sorted_by(|left, right| left < right) {
            return Err(CryptoError::Protocol("two approvers have the same key"));
        }
        if self.max_lifetime == 0 || self.audience.is_empty() || self.audience.len() > MAX_NAME_LEN {
            return Err(CryptoError::Protocol("the token lifetime or the service name is out of range"));
        }
        match self.rate_limit {
            Some(RateLimit { count: 0, .. } | RateLimit { window_seconds: 0, .. }) => {
                Err(CryptoError::Protocol("the rate limit is out of range"))
            }
            _ => Ok(()),
        }
    }

    #[must_use]
    pub fn hash(&self) -> Hash {
        let limit = self.rate_limit.unwrap_or(RateLimit { count: 0, window_seconds: 0 });
        let writer = Writer::new(APPROVALS_TAG)
            .u16(self.required)
            .u64(self.max_lifetime)
            .u32(limit.count)
            .u32(limit.window_seconds)
            .lp(self.audience.as_bytes());
        let writer = self.approvers.iter().fold(writer, |writer, approver| {
            writer.lp(approver.iss.as_bytes()).lp(approver.algorithm.name().as_bytes()).lp(&approver.public)
        });
        sha512(&writer.finish())
    }
}

/// What a token must authorize.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub key_id: &'a str,
    pub suite: Suite,
    pub digest: &'a [u8],
}

/// The local time values that a token is checked against, in Unix seconds.
#[derive(Clone, Copy)]
pub struct Clock {
    pub now: u64,
    /// The second of the restore. The used tokens of a node are not in its backup, and the `iat` of a used token can
    /// be [`MAX_CLOCK_SKEW`] ahead. So a token is valid only if its `iat` is later than both together. REQ-BKP-007
    pub restored_at: Option<u64>,
}

/// The identity of one valid token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub iss: String,
    pub jti: String,
    pub exp: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenError {
    Invalid(&'static str),
    /// The suite needs a post-quantum token, but this approver has a classical key.
    ClassicalDisallowed,
}

/// The content of a token before anybody verified its signature.
pub struct Claims<'a> {
    algorithm: String,
    signed: &'a [u8],
    signature: Vec<u8>,
    iss: String,
    aud: String,
    jti: String,
    iat: u64,
    exp: u64,
    key_id: String,
    suite_id: String,
    digest: String,
}

impl<'a> Claims<'a> {
    pub fn parse(token: &'a str) -> Result<Self, TokenError> {
        let invalid = TokenError::Invalid;
        let format = |_| invalid("format");
        let (signed, signature) = token.rsplit_once('.').ok_or(invalid("format"))?;
        let (header, payload) = signed.split_once('.').ok_or(invalid("format"))?;
        let fields = json::parse_object(&base64url_decode(header).map_err(format)?).map_err(format)?;
        let claims = json::parse_object(&base64url_decode(payload).map_err(format)?).map_err(format)?;
        let signature = base64url_decode(signature).map_err(format)?;
        if fields.contains_key("crit") {
            return Err(invalid("crit"));
        }
        let text = |map: &Map<String, Value>, name| map.get(name).and_then(Value::as_str).map(str::to_owned);
        let claim = |name| text(&claims, name).ok_or(invalid("missing claim"));
        let time = |name| claims.get(name).and_then(Value::as_u64).ok_or(invalid("missing claim"));
        let parsed = Self {
            algorithm: text(&fields, "alg").ok_or(invalid("alg"))?,
            signed: signed.as_bytes(),
            signature,
            iss: claim("iss")?,
            aud: claim("aud")?,
            jti: claim("jti")?,
            iat: time("iat")?,
            exp: time("exp")?,
            key_id: claim("key_id")?,
            suite_id: claim("suite_id")?,
            digest: claim("digest")?,
        };
        let valid = |name: &str| (1..=MAX_NAME_LEN).contains(&name.len());
        first_failure(&[(valid(&parsed.iss), "iss"), (valid(&parsed.jti), "jti")])?;
        Ok(parsed)
    }

    /// Checks what the token authorizes and that it is not expired. This says nothing about its signature.
    pub fn check(&self, request: Request<'_>, now: u64) -> Result<(), TokenError> {
        first_failure(&[
            (self.key_id == request.key_id, "key_id"),
            (self.suite_id == request.suite.id(), "suite_id"),
            (self.digest == to_hex(request.digest), "digest"),
            (self.exp > now, "exp"),
        ])
    }

    /// Checks the times of the token against the clock and the longest permitted lifetime. REQ-AUTH-028, 033
    pub fn check_times(&self, now: u64, max_lifetime: u64) -> Result<(), TokenError> {
        first_failure(&[
            (self.exp.saturating_sub(now) <= max_lifetime, "lifetime"),
            (self.iat <= now.saturating_add(MAX_CLOCK_SKEW), "iat"),
            (self.iat < self.exp && self.exp - self.iat <= max_lifetime, "lifetime"),
        ])
    }

    #[must_use]
    pub fn approval(self) -> Approval {
        Approval { iss: self.iss, jti: self.jti, exp: self.exp }
    }
}

fn first_failure(checks: &[(bool, &'static str)]) -> Result<(), TokenError> {
    checks.iter().find(|(good, _)| !good).map_or(Ok(()), |(_, name)| Err(TokenError::Invalid(name)))
}

/// Verifies one token against the policy, the request, and the clock.
pub fn verify(
    policy: &ApprovalPolicy,
    request: Request<'_>,
    clock: Clock,
    token: &str,
) -> Result<Approval, TokenError> {
    let invalid = TokenError::Invalid;
    let claims = Claims::parse(token)?;
    let approver = policy.approvers.iter().find(|approver| approver.iss == claims.iss);
    let approver = approver.ok_or(invalid("iss"))?;
    if !approver.algorithm.accepts(&claims.algorithm) {
        return Err(invalid("alg"));
    }
    if request.suite.has_pq() && approver.algorithm == Algorithm::Ed25519 {
        return Err(TokenError::ClassicalDisallowed);
    }
    let (signed, signature) = (claims.signed, &claims.signature);
    let verified = match (approver.algorithm, <&[u8; 32]>::try_from(approver.public.as_slice())) {
        (Algorithm::Ed25519, Ok(public)) => point::verify_ed25519(public, signed, signature),
        (Algorithm::MlDsa65, _) => pq::verify(&approver.public, signed, signature),
        (Algorithm::Ed25519, Err(_)) => Err(CryptoError::Signature),
    };
    verified.map_err(|_| invalid("signature"))?;
    first_failure(&[(claims.aud == policy.audience, "aud")])?;
    claims.check(request, clock.now)?;
    claims.check_times(clock.now, policy.max_lifetime)?;
    first_failure(&[(
        clock.restored_at.is_none_or(|restored| claims.iat > restored.saturating_add(MAX_CLOCK_SKEW)),
        "iat before restore",
    )])?;
    Ok(claims.approval())
}

/// The private key of an approver.
pub struct ApproverKey {
    seed: Secret32,
    signer: Signer,
}

enum Signer {
    Ed25519(Ed25519KeyPair),
    MlDsa65(pq::PqKey),
}

impl ApproverKey {
    pub fn generate(algorithm: Algorithm) -> Result<Self, CryptoError> {
        Self::from_seed(algorithm, random_secret()?.expose_secret())
    }

    pub fn from_seed(algorithm: Algorithm, seed: &[u8]) -> Result<Self, CryptoError> {
        let signer = match algorithm {
            Algorithm::Ed25519 => Ed25519KeyPair::from_seed_unchecked(seed)
                .map(Signer::Ed25519)
                .map_err(|_| CryptoError::Key("invalid Ed25519 seed"))?,
            Algorithm::MlDsa65 => Signer::MlDsa65(pq::PqKey::from_seed(seed)?),
        };
        Ok(Self { seed: secret_from(seed)?, signer })
    }

    /// Returns the seed for encrypted storage.
    #[must_use]
    pub const fn seed(&self) -> &Secret32 {
        &self.seed
    }

    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match self.signer {
            Signer::Ed25519(_) => Algorithm::Ed25519,
            Signer::MlDsa65(_) => Algorithm::MlDsa65,
        }
    }

    #[must_use]
    pub fn public(&self) -> Vec<u8> {
        match &self.signer {
            Signer::Ed25519(key) => key.public_key().as_ref().to_vec(),
            Signer::MlDsa65(key) => key.public(),
        }
    }

    /// Signs a token. The caller supplies every claim.
    pub fn issue(&self, claims: &Map<String, Value>) -> Result<String, CryptoError> {
        let header = format!(r#"{{"alg":"{}"}}"#, self.algorithm().name());
        let payload = serde_json::to_vec(claims).map_err(|_| CryptoError::Internal)?;
        let signed = format!("{}.{}", base64url_encode(header.as_bytes()), base64url_encode(&payload));
        let signature = match &self.signer {
            Signer::Ed25519(key) => key.sign(signed.as_bytes()).as_ref().to_vec(),
            Signer::MlDsa65(key) => key.sign(signed.as_bytes())?,
        };
        Ok(format!("{signed}.{}", base64url_encode(&signature)))
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes bytes as base64url text without padding.
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let bits = (0..3).fold(0_u32, |bits, at| bits << 8 | u32::from(chunk.get(at).copied().unwrap_or(0)));
        for digit in 0..=chunk.len() {
            let index = usize::try_from(bits >> (18 - 6 * digit) & 63).unwrap_or(0);
            out.push(ALPHABET.get(index).copied().map_or('A', char::from));
        }
    }
    out
}

/// Decodes base64url text. Padding, other characters, and nonzero spare bits are invalid.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>, CryptoError> {
    let bad = CryptoError::Encoding("invalid base64url text");
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.as_bytes().chunks(4) {
        let mut bits = 0_u32;
        for byte in chunk {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return Err(bad),
            };
            bits = bits << 6 | u32::from(value);
        }
        bits <<= 6 * (4 - chunk.len());
        let [_, bytes @ ..] = bits.to_be_bytes();
        let (used, spare) = bytes.split_at_checked(chunk.len() - 1).ok_or(bad.clone())?;
        if used.is_empty() || spare.iter().any(|byte| *byte != 0) {
            return Err(bad);
        }
        out.extend_from_slice(used);
    }
    Ok(out)
}
