//! The policy file of one key group. Signer nodes, clients, and tools read the same file.
//! REQ-ARCH-021 to 026, REQ-AUTH-001, 016, 020, 022 to 026

use crate::{Hex, HexArray, proof::Group};
use serde::{Deserialize, Serialize};
use smpc_crypto::{
    Suite,
    identity::IdentityPublic,
    token::{Algorithm, ApprovalPolicy, Approver, RateLimit},
};
use std::{fmt, path::Path};

/// The default maximum token lifetime in seconds. REQ-AUTH-026
pub const DEFAULT_LIFETIME: u64 = 86400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

/// The text form of a policy.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub key_id: String,
    pub suite_id: String,
    pub t: u16,
    /// The `aud` claim that every token must contain.
    pub service_name: String,
    pub required_approvals: u16,
    #[serde(default = "default_lifetime")]
    pub max_token_lifetime_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimitFile>,
    /// The signer nodes in the order of their participant IDs.
    #[serde(rename = "signer")]
    pub signers: Vec<SignerFile>,
    #[serde(rename = "approver", default)]
    pub approvers: Vec<ApproverFile>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitFile {
    pub count: u32,
    pub window_seconds: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerFile {
    pub name: String,
    pub ed25519: HexArray<32>,
    pub ml_dsa_65: Hex,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverFile {
    pub iss: String,
    pub alg: String,
    pub public_key: Hex,
}

const fn default_lifetime() -> u64 {
    DEFAULT_LIFETIME
}

/// A checked policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub group: Group,
    pub approvals: ApprovalPolicy,
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let file: PolicyFile =
            toml::from_str(text).map_err(|error| PolicyError(error.message().to_owned()))?;
        Self::from_file(&file)
    }

    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let text = std::fs::read_to_string(path).map_err(|error| PolicyError(error.to_string()));
        text.and_then(|text| Self::parse(&text))
            .map_err(|error| PolicyError(format!("{}: {error}", path.display())))
    }

    pub fn from_file(file: &PolicyFile) -> Result<Self, PolicyError> {
        let wrong = |error: smpc_crypto::CryptoError| PolicyError(error.to_string());
        let mut members = Vec::new();
        for signer in &file.signers {
            members.push((
                signer.name.clone(),
                IdentityPublic::new(&signer.ed25519.0, &signer.ml_dsa_65.0).map_err(wrong)?,
            ));
        }
        let suite: Suite = file.suite_id.parse().map_err(wrong)?;
        let group = Group::new(&file.key_id, suite, file.t, members).map_err(wrong)?;
        let mut approvers = Vec::new();
        for approver in &file.approvers {
            let algorithm = approver.alg.parse().map_err(wrong)?;
            approvers.push(Approver::new(&approver.iss, algorithm, &approver.public_key.0).map_err(wrong)?);
        }
        approvers.sort_by(|left, right| left.iss.cmp(&right.iss));
        let approvals = ApprovalPolicy {
            required: file.required_approvals,
            max_lifetime: file.max_token_lifetime_seconds,
            rate_limit: file
                .rate_limit
                .map(|limit| RateLimit { count: limit.count, window_seconds: limit.window_seconds }),
            audience: file.service_name.clone(),
            approvers,
        };
        approvals.check().map_err(wrong)?;
        // REQ-AUTH-034: with fewer ones this key group could never sign, because classical tokens do not count.
        let quantum = approvals.approvers.iter().filter(|one| one.algorithm == Algorithm::MlDsa65).count();
        if suite.has_pq() && quantum < usize::from(approvals.required) {
            return Err(PolicyError(
                "the suite needs an ML-DSA-65 approver for each required approval".to_owned(),
            ));
        }
        Ok(Self { group, approvals })
    }

    /// Reads every `*.toml` file of a directory. One invalid file makes the complete set invalid.
    pub fn load_dir(directory: &Path) -> Result<std::collections::BTreeMap<String, Self>, PolicyError> {
        let place = |error: std::io::Error| PolicyError(format!("{}: {error}", directory.display()));
        let mut policies = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(directory).map_err(place)? {
            let path = entry.map_err(place)?.path();
            if path.extension().is_none_or(|extension| extension != "toml") {
                continue;
            }
            let policy = Self::load(&path)?;
            let key_id = policy.group.key_id.clone();
            if policies.insert(key_id.clone(), policy).is_some() {
                return Err(PolicyError(format!("two policy files define the key group {key_id}")));
            }
        }
        Ok(policies)
    }
}
