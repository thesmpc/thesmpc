//! The JSON bodies of the internal API, and the key record of the public API.

use crate::{ApiError, ErrorCode, Hex, HexArray};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use smpc_crypto::{
    CryptoError, Hash, Suite, envelope::Envelope, frost::CommitPair, group::GroupPublic,
    identity::DualSignature, json,
};
use std::collections::BTreeMap;

/// Parses a request body. Repeated and unknown member names are invalid.
pub fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    let value = json::parse(body).map_err(|_| ErrorCode::InvalidParams)?;
    serde_json::from_value(value).map_err(|_| ErrorCode::InvalidParams.into())
}

/// Encodes a response body.
pub fn encode(value: &impl Serialize) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(value).map_err(|_| ErrorCode::Internal.into())
}

/// Parses a `suite_id`. REQ-CRYP-003
pub fn suite(id: &str) -> Result<Suite, ApiError> {
    id.parse().map_err(|_| ErrorCode::UnknownSuite.into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeWire {
    pub signed: Hex,
    pub ed25519: HexArray<64>,
    pub ml_dsa_65: Hex,
}

impl From<&Envelope> for EnvelopeWire {
    fn from(envelope: &Envelope) -> Self {
        Self {
            signed: Hex(envelope.signed_bytes()),
            ed25519: HexArray(envelope.signature.ed25519),
            ml_dsa_65: Hex(envelope.signature.ml_dsa_65.clone()),
        }
    }
}

impl TryFrom<&EnvelopeWire> for Envelope {
    type Error = CryptoError;

    fn try_from(wire: &EnvelopeWire) -> Result<Self, CryptoError> {
        let signature = DualSignature { ed25519: wire.ed25519.0, ml_dsa_65: wire.ml_dsa_65.0.clone() };
        Self::decode(&wire.signed.0, signature)
    }
}

/// Decodes a list of envelopes. This does not verify them.
pub fn envelopes(list: &[EnvelopeWire]) -> Result<Vec<Envelope>, CryptoError> {
    list.iter().map(TryInto::try_into).collect()
}

#[must_use]
pub fn to_wire<'a>(list: impl IntoIterator<Item = &'a Envelope>) -> Vec<EnvelopeWire> {
    list.into_iter().map(Into::into).collect()
}

/// `POST /internal/init/round1` and `POST /internal/refresh/round1`
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Round1Request {
    pub session_id: HexArray<32>,
    pub key_id: String,
    pub suite_id: String,
    pub t: u16,
    pub n: u16,
    pub policy_hash: HexArray<64>,
    /// The generation to refresh. Absent in a creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_generation: Option<HexArray<64>>,
}

/// The second and third step of a creation or a refresh.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackagesRequest {
    pub session_id: HexArray<32>,
    pub key_id: String,
    pub suite_id: String,
    /// Round 2: the `n` Round 1 envelopes. Finalize: one share envelope from each peer.
    pub envelopes: Vec<EnvelopeWire>,
}

/// The last step of a creation or a refresh.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitRequest {
    pub key_id: String,
    pub suite_id: String,
    pub confirmations: Vec<EnvelopeWire>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeRequest {
    pub key_id: String,
    pub suite_id: String,
    pub activations: Vec<EnvelopeWire>,
    pub receipts: Vec<EnvelopeWire>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvelopeResponse {
    pub envelope: EnvelopeWire,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvelopesResponse {
    pub envelopes: Vec<EnvelopeWire>,
}

/// Exactly one of the two fields is present.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FinalizeResponse {
    pub confirmation: Option<EnvelopeWire>,
    pub complaint: Option<EnvelopeWire>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PurgeResponse {
    pub key_id: String,
    pub generation: HexArray<64>,
    pub removed: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignRound1Request {
    pub session_id: HexArray<32>,
    pub key_id: String,
    pub suite_id: String,
    pub generation: HexArray<64>,
}

/// `POST /internal/sign/abort`
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignAbortRequest {
    pub session_id: HexArray<32>,
    pub key_id: String,
    pub suite_id: String,
}

/// The session that can no longer sign.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignAbortResponse {
    pub session_id: HexArray<32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitWire {
    pub participant_id: u16,
    pub hiding: HexArray<32>,
    pub binding: HexArray<32>,
}

impl From<CommitPair> for CommitWire {
    fn from(pair: CommitPair) -> Self {
        Self { participant_id: pair.id, hiding: HexArray(pair.hiding), binding: HexArray(pair.binding) }
    }
}

impl From<CommitWire> for CommitPair {
    fn from(wire: CommitWire) -> Self {
        Self { id: wire.participant_id, hiding: wire.hiding.0, binding: wire.binding.0 }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignRound2Request {
    pub session_id: HexArray<32>,
    pub key_id: String,
    pub suite_id: String,
    pub generation: HexArray<64>,
    /// Empty for the PQ-only suite.
    pub commits: Vec<CommitWire>,
    pub message_digest: Hex,
    pub approval_tokens: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignRound2Response {
    pub participant_id: u16,
    pub signature_share: Option<HexArray<32>>,
    pub pq_signature: Option<Hex>,
}

/// One held generation with its public data and the statements that the node verified or signed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GenerationWire {
    pub generation: HexArray<64>,
    pub key_epoch: u64,
    pub state: String,
    pub backed_up: bool,
    pub group_key: Hex,
    pub verifying_shares: BTreeMap<u16, Hex>,
    pub confirmations: Vec<EnvelopeWire>,
    pub activations: Vec<EnvelopeWire>,
}

/// `GET /internal/keys/{key_id}?nonce=...`
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyStatusResponse {
    pub status: EnvelopeWire,
    pub generations: Vec<GenerationWire>,
    pub receipt: Option<EnvelopeWire>,
}

/// `GET /internal/audit/head?nonce=...`
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditHeadResponse {
    pub head: EnvelopeWire,
}

/// `GET /internal/health`
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignerHealth {
    pub name: String,
    pub version: String,
    pub git_commit: String,
    pub storage_ok: bool,
    pub backup_required: bool,
}

/// The public data of one key group with the proof that all signer nodes agree on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRecord {
    pub key_id: String,
    pub suite_id: String,
    pub t: u16,
    pub n: u16,
    pub key_epoch: u64,
    pub generation: HexArray<64>,
    pub group_key: Hex,
    pub verifying_shares: BTreeMap<u16, Hex>,
    pub policy_hash: HexArray<64>,
    pub confirmations: Vec<EnvelopeWire>,
    pub activations: Vec<EnvelopeWire>,
}

/// Rebuilds the public data of a generation from its wire form.
pub fn public_data(
    suite: Suite,
    size: (u16, u16),
    group_key: &Hex,
    shares: &BTreeMap<u16, Hex>,
) -> Result<GroupPublic, CryptoError> {
    let shares = shares.iter().map(|(id, share)| (*id, share.0.clone())).collect();
    GroupPublic::from_parts(suite, size.0, size.1, &group_key.0, &shares)
}

#[must_use]
pub fn shares_to_wire(public: &GroupPublic) -> BTreeMap<u16, Hex> {
    public.verifying_shares().into_iter().map(|(id, share)| (id, Hex(share))).collect()
}

/// The result of a signing request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureRecord {
    pub session_id: HexArray<32>,
    pub suite_id: String,
    pub key_epoch: u64,
    pub generation: HexArray<64>,
    pub signature_payload: Hex,
    pub participant_ids: Vec<u16>,
}

/// Reads one 32-byte `nonce` parameter from a query text.
pub fn nonce(query: Option<&str>) -> Result<Option<[u8; 32]>, ApiError> {
    match parameters(query, &["nonce"])?.as_slice() {
        [Some(value)] => {
            Ok(Some(smpc_crypto::encoding::array_from_hex(value).map_err(|_| ErrorCode::InvalidParams)?))
        }
        _ => Ok(None),
    }
}

/// Reads the named parameters of a query text. An unknown or repeated name is an error.
pub fn parameters(query: Option<&str>, names: &[&str]) -> Result<Vec<Option<String>>, ApiError> {
    let mut values = vec![None; names.len()];
    for part in query.unwrap_or_default().split('&').filter(|part| !part.is_empty()) {
        let (name, value) = part.split_once('=').ok_or(ErrorCode::InvalidParams)?;
        let place = names.iter().position(|known| *known == name).and_then(|index| values.get_mut(index));
        let place = place.filter(|place| place.is_none()).ok_or(ErrorCode::InvalidParams)?;
        *place = Some(percent_decode(value).ok_or(ErrorCode::InvalidParams)?);
    }
    Ok(values)
}

fn percent_decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((first, tail)) = rest.split_first() {
        rest = tail;
        let byte = if *first == b'%' {
            let (digits, tail) = rest.split_at_checked(2)?;
            rest = tail;
            let digits = std::str::from_utf8(digits).ok().filter(|digits| !digits.starts_with('+'))?;
            u8::from_str_radix(digits, 16).ok()?
        } else {
            *first
        };
        out.push(byte);
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;

/// The generation ID in text form, for logs and status output.
#[must_use]
pub fn short(generation: &Hash) -> String {
    smpc_crypto::encoding::to_hex(generation).chars().take(16).collect()
}
