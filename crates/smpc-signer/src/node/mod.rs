//! The state machine of a signer node. One thread owns it, so no two requests run at the same time.

mod audit;
mod keys;
mod sign;

use crate::{
    Hook, NoHook, internal, storage,
    store::{KeyGroup, Store, Tx, secret},
};
use rusqlite::params;
use secrecy::ExposeSecret;
use smpc_crypto::{
    Hash, SessionId,
    encoding::valid_key_id,
    envelope::{ALL, Envelope, Header, HeldGeneration, Kind, NO_BASE, StatusBody},
    identity::IdentityKey,
};
use smpc_proto::{
    ApiError, ErrorCode, GIT_COMMIT, Hex, HexArray, VERSION,
    generation::{Refusal, State},
    log,
    policy::Policy,
    wire::{self, GenerationWire, KeyStatusResponse, SignerHealth},
};
use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

/// All policies by `key_id`.
pub type Policies = BTreeMap<String, Policy>;

/// How long a session can stay open. Only tests use other values.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub key_session: Duration,
    pub sign_session: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { key_session: Duration::from_secs(60), sign_session: Duration::from_secs(30) }
    }
}

pub struct Node<H: Hook = NoHook> {
    name: String,
    store: Store,
    identity: IdentityKey,
    restored_at: Option<u64>,
    policies: Policies,
    key_sessions: HashMap<String, keys::KeySession>,
    nonces: HashMap<SessionId, sign::Nonce>,
    limits: Limits,
    cleaned: u64,
    hook: H,
}

fn refused(refusal: Refusal) -> ApiError {
    let code = match refusal {
        Refusal::KeyExists => ErrorCode::KeyExists,
        Refusal::NotHeld => ErrorCode::EpochMismatch,
        Refusal::BackupRequired => ErrorCode::BackupRequired,
    };
    code.into()
}

/// Finds the policy of a key group and the participant ID of this node. REQ-ARCH-024, 025
fn find_policy<'a>(
    policies: &'a Policies,
    identity: &IdentityKey,
    key_id: &str,
    suite_id: Option<&str>,
) -> Result<(&'a Policy, u16), ApiError> {
    if !valid_key_id(key_id) {
        return Err(ErrorCode::InvalidParams.into());
    }
    let suite = suite_id.map(wire::suite).transpose()?;
    let policy = policies.get(key_id).ok_or(ErrorCode::PolicyMismatch)?;
    if suite.is_some_and(|suite| suite != policy.group.suite) {
        return Err(ErrorCode::PolicyMismatch.into());
    }
    let participant = policy.group.participant(identity.public()).ok_or(ErrorCode::PolicyMismatch)?;
    Ok((policy, participant))
}

/// Loads the stored key group and checks that the policy still fits. REQ-ARCH-026
fn stored_group(tx: &Tx<'_>, policy: &Policy) -> Result<KeyGroup, ApiError> {
    let group = tx.group(&policy.group.key_id)?.ok_or(ErrorCode::KeyNotFound)?;
    if group.policy_hash != *policy.group.policy_hash() {
        return Err(ErrorCode::PolicyMismatch.into());
    }
    Ok(group)
}

/// Returns a header of this node with the fixed fields of a key group.
fn header(policy: &Policy, sender: u16, kind: Kind) -> Header {
    Header {
        kind,
        session: [0; 32],
        key_id: policy.group.key_id.clone(),
        suite: Some(policy.group.suite),
        policy_hash: *policy.group.policy_hash(),
        sender,
        receiver: ALL,
        base: NO_BASE,
    }
}

impl<H: Hook> Node<H> {
    /// Loads the node and closes every signing session that a former process left open. REQ-SIGN-033
    pub fn start(store: Store, name: &str, policies: Policies, hook: H) -> Result<Self, String> {
        let seeds = store.secret(secret::IDENTITY)?;
        let (ed25519, ml_dsa_65) =
            seeds.expose_secret().split_at_checked(32).ok_or("the identity key is damaged")?;
        let identity = IdentityKey::from_seeds(ed25519, ml_dsa_65).map_err(|error| error.to_string())?;
        let restored_at = store.meta("restored_at")?;
        let restored_at = restored_at.and_then(|value| value.try_into().ok()).map(u64::from_be_bytes);
        store
            .db
            .execute("UPDATE sign_sessions SET state = 'CLOSED' WHERE state = 'COMMITTED'", [])
            .map_err(|error| error.to_string())?;
        // The log can contain old shares if a former process stopped during a purge.
        store.truncate_log().map_err(|error| error.to_string())?;
        Ok(Self {
            name: name.to_owned(),
            store,
            identity,
            restored_at,
            policies,
            key_sessions: HashMap::new(),
            nonces: HashMap::new(),
            limits: hook.limits(),
            cleaned: 0,
            hook,
        })
    }

    /// Replaces the complete policy set. REQ-ARCH-027
    pub fn set_policies(&mut self, policies: Policies) {
        self.policies = policies;
    }

    /// Ends expired sessions and deletes old records. The caller runs it every second. REQ-SIGN-027, REQ-DKG-046
    pub fn tick(&mut self) {
        let now = Instant::now();
        self.key_sessions.retain(|_, session| session.expires > now);
        let expired: Vec<_> = self
            .nonces
            .iter()
            .filter(|(_, nonce)| nonce.expires <= now)
            .map(|(session, _)| *session)
            .collect();
        for session in expired {
            self.nonces.remove(&session);
            self.close(&session);
        }
        let now = log::now();
        if now >= self.cleaned + 60 {
            self.cleaned = now;
            self.clean(now);
        }
    }

    pub(super) fn close(&self, session: &SessionId) {
        let sql = "UPDATE sign_sessions SET state = 'CLOSED' WHERE session_id = ?1 AND state = 'COMMITTED'";
        if let Err(error) = self.store.db.execute(sql, [session]) {
            storage(error);
        }
    }

    /// Deletes records that can no longer decide anything. One extra day covers a clock that moves back.
    fn clean(&self, now: u64) {
        let limit = now.saturating_sub(86400);
        for sql in ["DELETE FROM tokens WHERE exp < ?1", "DELETE FROM sign_sessions WHERE expires < ?1"] {
            if let Err(error) = self.store.db.execute(sql, params![limit]) {
                storage(error);
            }
        }
    }

    /// Returns the signed key status with the public data and the stored statements. REQ-REFR-027, REQ-AUTH-031
    pub fn key_status(&mut self, key_id: &str, nonce: [u8; 32]) -> Result<KeyStatusResponse, ApiError> {
        let (policy, participant) = find_policy(&self.policies, &self.identity, key_id, None)?;
        let tx = self.store.begin()?;
        let group = stored_group(&tx, policy)?;
        let list = tx.generations(key_id)?;
        let held = list.list().iter().map(|held| HeldGeneration {
            id: held.id,
            epoch: held.epoch,
            state: held.state.number(),
            backed_up: held.backed_up,
        });
        let body = StatusBody { nonce, approvals: policy.approvals.hash(), held: held.collect() };
        let header = header(policy, participant, Kind::Status);
        let status = Envelope::sign(header, body.encode(), &self.identity).map_err(internal)?;
        let mut generations = Vec::new();
        for held in list.list() {
            let data = tx.generation(key_id, &held.id)?;
            generations.push(GenerationWire {
                generation: HexArray(held.id),
                key_epoch: held.epoch,
                state: held.state.name().to_owned(),
                backed_up: held.backed_up,
                verifying_shares: data.shares()?,
                group_key: Hex(data.group_key),
                confirmations: tx.records(key_id, &held.id, Kind::Confirmation)?,
                activations: tx.records(key_id, &held.id, Kind::Activation)?,
            });
        }
        let receipt = tx.receipt(&group.key_id)?;
        Ok(KeyStatusResponse { status: (&status).into(), generations, receipt })
    }

    /// Answers the health request. REQ-BKP-004, REQ-OPS-018
    pub fn health(&mut self) -> SignerHealth {
        let storage_ok = self.store.test_write().is_ok();
        let sql = "SELECT count(*) FROM generations WHERE state = ?1 AND backed_up = 0";
        let missing = self.store.db.query_row(sql, [State::Active.number()], |row| row.get::<_, i64>(0));
        SignerHealth {
            name: self.name.clone(),
            version: VERSION.to_owned(),
            git_commit: GIT_COMMIT.to_owned(),
            storage_ok: storage_ok && missing.is_ok(),
            backup_required: missing.is_ok_and(|missing| missing > 0),
        }
    }
}

/// Signs the receipt for the generations in a backup. REQ-BKP-010
pub(crate) fn sign_receipt(
    identity: &IdentityKey,
    group: &KeyGroup,
    generations: &[Hash],
) -> Result<Envelope, ApiError> {
    let mut list = generations.to_vec();
    list.sort_unstable();
    let header = Header {
        kind: Kind::Receipt,
        session: [0; 32],
        key_id: group.key_id.clone(),
        suite: Some(group.suite),
        policy_hash: group.policy_hash,
        sender: group.participant,
        receiver: ALL,
        base: NO_BASE,
    };
    Envelope::sign(header, smpc_crypto::envelope::ReceiptBody(list).encode(), identity).map_err(internal)
}
