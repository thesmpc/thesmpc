//! Signing. A nonce pair lives only in memory and signs at most once.

use super::{Node, audit, find_policy, keys::load_share, stored_group};
use crate::{Hook, internal, storage, store::Tx};
use rusqlite::{OptionalExtension, params};
use secrecy::ExposeSecret;
use serde_json::json;
use smpc_crypto::{
    Hash, SessionId,
    encoding::{signing_payload, to_hex},
    frost::{self, CommitPair, NoncePair},
    pq::PqKey,
    token::{self, Approval, ApprovalPolicy, Clock, MAX_TOKENS, Request, TokenError},
};
use smpc_proto::{
    ApiError, ErrorCode, Hex, HexArray, MAX_DIGEST_LEN,
    generation::Generations,
    log,
    wire::{
        CommitWire, SignAbortRequest, SignAbortResponse, SignRound1Request, SignRound2Request,
        SignRound2Response,
    },
};
use std::{collections::BTreeSet, time::Instant};

/// The largest number of active nonce pairs of one key group. REQ-SIGN-009
pub const MAX_NONCES: usize = 100;

pub(super) struct Nonce {
    pair: NoncePair,
    key_id: String,
    generation: Hash,
    pub(super) expires: Instant,
}

/// Checks that a generation can sign. REQ-DKG-034, REQ-SIGN-034
fn check_generation(generations: &Generations, id: Hash) -> Result<u64, ApiError> {
    if generations.active().is_none() {
        return Err(ErrorCode::KeyNotActive.into());
    }
    Ok(generations.usable(id).map_err(|_| ErrorCode::EpochMismatch)?.epoch)
}

impl<H: Hook> Node<H> {
    /// Round 1: creates a nonce pair in memory and returns the public half.
    pub fn sign_round1(&mut self, request: &SignRound1Request) -> Result<CommitWire, ApiError> {
        self.round1(request).map_err(|error| error.session(&request.session_id.0))
    }

    fn round1(&mut self, request: &SignRound1Request) -> Result<CommitWire, ApiError> {
        self.tick();
        let (key_id, session) = (&request.key_id, request.session_id.0);
        let (policy, _) = find_policy(&self.policies, &self.identity, key_id, Some(&request.suite_id))?;
        if !policy.group.suite.has_frost() {
            return Err(ErrorCode::InvalidParams.into());
        }
        let tx = self.store.begin()?;
        stored_group(&tx, policy)?;
        check_generation(&tx.generations(key_id)?, request.generation.0)?;
        if self.key_sessions.get(key_id).is_some_and(super::keys::KeySession::blocks_signing) {
            return Err(ErrorCode::RefreshActive.into());
        }
        // Each key group has its own limit, so the clients of one cannot stop another one.
        if self.nonces.values().filter(|nonce| nonce.key_id == *key_id).count() >= MAX_NONCES {
            return Err(ErrorCode::NoncePool.into());
        }
        let (_, share) = load_share(&tx, policy, &request.generation.0)?;
        let pair = NoncePair::generate(&share).map_err(internal)?;
        let commit = pair.commit();
        let limit = self.limits.sign_session;
        let sql = "INSERT OR IGNORE INTO sign_sessions(session_id, key_id, generation, state, expires)
            VALUES (?1, ?2, ?3, 'COMMITTED', ?4)";
        let row = params![session, key_id, request.generation.0, log::now() + limit.as_secs()];
        if tx.tx.execute(sql, row).map_err(storage)? != 1 {
            return Err(ErrorCode::NonceState.into());
        }
        self.hook.at("crash-point/round1-before");
        tx.commit()?;
        self.hook.at("crash-point/round1-after");
        let nonce = Nonce {
            pair,
            key_id: key_id.clone(),
            generation: request.generation.0,
            expires: Instant::now() + limit,
        };
        self.nonces.insert(session, nonce);
        Ok(commit.into())
    }

    /// Deletes the nonce pair of a session that failed somewhere else. REQ-SIGN-049
    ///
    /// A repeated request, or one for a session that already signed, changes nothing.
    pub fn sign_abort(&mut self, request: &SignAbortRequest) -> Result<SignAbortResponse, ApiError> {
        let (key_id, session) = (&request.key_id, request.session_id.0);
        find_policy(&self.policies, &self.identity, key_id, Some(&request.suite_id))
            .map_err(|error| error.session(&session))?;
        if self.nonces.get(&session).is_some_and(|nonce| nonce.key_id == *key_id) {
            self.nonces.remove(&session);
            self.close(&session);
        }
        Ok(SignAbortResponse { session_id: request.session_id })
    }

    /// Round 2: checks every approval, then uses up the session, and only then signs.
    ///
    /// The checks run in the order of `SPEC.md` Section 12.3. A rejected request changes nothing.
    pub fn sign_round2(&mut self, request: &SignRound2Request) -> Result<SignRound2Response, ApiError> {
        self.round2(request).map_err(|error| error.session(&request.session_id.0))
    }

    fn round2(&mut self, request: &SignRound2Request) -> Result<SignRound2Response, ApiError> {
        self.tick();
        let (key_id, session) = (&request.key_id, request.session_id.0);
        let digest = &request.message_digest.0;
        if digest.is_empty() || digest.len() > MAX_DIGEST_LEN || request.approval_tokens.len() > MAX_TOKENS {
            return Err(ErrorCode::InvalidParams.into());
        }
        let (policy, me) = find_policy(&self.policies, &self.identity, key_id, Some(&request.suite_id))?;
        let suite = policy.group.suite;
        let tx = self.store.begin()?;
        stored_group(&tx, policy)?;
        let epoch = check_generation(&tx.generations(key_id)?, request.generation.0)?;
        if self.key_sessions.get(key_id).is_some_and(super::keys::KeySession::blocks_signing) {
            return Err(ErrorCode::RefreshActive.into());
        }

        let state = session_state(&tx, &session)?;
        let nonce = self.nonces.get(&session).filter(|nonce| nonce.key_id == *key_id);
        match (suite.has_frost(), state.as_deref(), nonce) {
            (true, Some("COMMITTED"), Some(nonce)) if nonce.generation != request.generation.0 => {
                return Err(ErrorCode::EpochMismatch.into());
            }
            (true, Some("COMMITTED"), Some(_)) | (false, None, None) => {}
            _ => return Err(ErrorCode::NonceState.into()),
        }

        let now = log::now();
        let clock = Clock { now, restored_at: self.restored_at };
        let approvals =
            check_tokens(&tx, &policy.approvals, Request { key_id, suite, digest }, clock, request)?;

        let commits: Vec<CommitPair> = request.commits.iter().copied().map(Into::into).collect();
        let share = match nonce {
            Some(nonce) => {
                let (_, share) = load_share(&tx, policy, &request.generation.0)?;
                frost::check_commits(&share.public, &commits).map_err(|_| ErrorCode::InvalidParams)?;
                if !commits.contains(&nonce.pair.commit()) {
                    return Err(ErrorCode::InvalidParams.into());
                }
                Some(share)
            }
            None if commits.is_empty() => None,
            None => return Err(ErrorCode::InvalidParams.into()),
        };
        let pq_key = if suite.has_pq() {
            Some(PqKey::from_seed(tx.pq_seed(key_id)?.expose_secret()).map_err(internal)?)
        } else {
            None
        };

        check_rate(&tx, &policy.approvals, key_id, now)?;
        consume(&tx, suite.has_frost(), request, now + self.limits.sign_session.as_secs())?;
        for approval in &approvals {
            let sql = "INSERT INTO tokens(iss, jti, exp) VALUES (?1, ?2, ?3)";
            tx.tx.execute(sql, params![approval.iss, approval.jti, approval.exp]).map_err(storage)?;
        }
        let names: Vec<_> =
            approvals.iter().map(|approval| json!({"iss": approval.iss, "jti": approval.jti})).collect();
        let record = json!({
            "session_id": request.session_id,
            "key_id": key_id,
            "suite_id": suite.id(),
            "key_epoch": epoch,
            "generation": request.generation,
            "participant_id": me,
            "message_digest": to_hex(digest),
            "approvals": names,
            "timestamp": log::utc(now),
        });
        audit::append(&tx, record)?;
        // From here on the nonce pair is gone, even if the disk fails. REQ-SIGN-018
        let nonce = self.nonces.remove(&session);
        self.hook.at("crash-point/consume-before");
        tx.commit()?;
        self.hook.at("crash-point/consume-after");

        let payload = signing_payload(suite, key_id, digest, &session);
        let signature_share = match (nonce, share) {
            (Some(nonce), Some(share)) => {
                Some(HexArray(frost::sign_share(nonce.pair, &share, &commits, &payload).map_err(internal)?))
            }
            _ => None,
        };
        let pq_signature = pq_key.map(|key| key.sign(&payload)).transpose().map_err(internal)?.map(Hex);
        self.hook.at("crash-point/signed");
        Ok(SignRound2Response { participant_id: me, signature_share, pq_signature })
    }
}

fn session_state(tx: &Tx<'_>, session: &SessionId) -> Result<Option<String>, ApiError> {
    let sql = "SELECT state FROM sign_sessions WHERE session_id = ?1";
    tx.tx.query_row(sql, [session], |row| row.get(0)).optional().map_err(storage)
}

/// Verifies every token and counts the distinct approvers. REQ-AUTH-003 to 013, 021, 022
fn check_tokens(
    tx: &Tx<'_>,
    policy: &ApprovalPolicy,
    wanted: Request<'_>,
    clock: Clock,
    request: &SignRound2Request,
) -> Result<Vec<Approval>, ApiError> {
    let mut approvals = Vec::<Approval>::new();
    for text in &request.approval_tokens {
        let approval = token::verify(policy, wanted, clock, text).map_err(|error| match error {
            TokenError::Invalid(reason) => {
                log::message("token_rejected", reason);
                ErrorCode::TokenInvalid
            }
            TokenError::ClassicalDisallowed => ErrorCode::TokenClassical,
        })?;
        let sql = "SELECT 1 FROM tokens WHERE iss = ?1 AND jti = ?2";
        let used =
            tx.tx.query_row(sql, [&approval.iss, &approval.jti], |_| Ok(())).optional().map_err(storage)?;
        if used.is_some()
            || approvals.iter().any(|other| other.iss == approval.iss && other.jti == approval.jti)
        {
            return Err(ErrorCode::TokenReplayed.into());
        }
        approvals.push(approval);
    }
    let approvers: BTreeSet<_> = approvals.iter().map(|approval| approval.iss.as_str()).collect();
    if approvers.len() < usize::from(policy.required) {
        return Err(ErrorCode::ApprovalsInsufficient.into());
    }
    Ok(approvals)
}

/// Counts this signature against the local limit. REQ-AUTH-010, 016, 017
fn check_rate(tx: &Tx<'_>, policy: &ApprovalPolicy, key_id: &str, now: u64) -> Result<(), ApiError> {
    let Some(limit) = policy.rate_limit else { return Ok(()) };
    let start = now.saturating_sub(limit.window_seconds.into());
    tx.tx
        .execute("DELETE FROM rate WHERE key_id = ?1 AND at <= ?2", params![key_id, start])
        .map_err(storage)?;
    let sql = "SELECT count(*) FROM rate WHERE key_id = ?1";
    let count: u32 = tx.tx.query_row(sql, [key_id], |row| row.get(0)).map_err(storage)?;
    if count >= limit.count {
        return Err(ErrorCode::RateLimit.into());
    }
    tx.tx
        .execute("INSERT INTO rate(key_id, at) VALUES (?1, ?2)", params![key_id, now])
        .map(drop)
        .map_err(storage)
}

/// Marks the session as used. Exactly one record must change. REQ-SIGN-017, 040, 041
fn consume(tx: &Tx<'_>, has_frost: bool, request: &SignRound2Request, expires: u64) -> Result<(), ApiError> {
    let session = request.session_id.0;
    let changed = if has_frost {
        let sql = "UPDATE sign_sessions SET state = 'CONSUMED' WHERE session_id = ?1 AND state = 'COMMITTED'";
        tx.tx.execute(sql, [session])
    } else {
        let sql = "INSERT OR IGNORE INTO sign_sessions(session_id, key_id, generation, state, expires)
            VALUES (?1, ?2, ?3, 'CONSUMED', ?4)";
        tx.tx.execute(sql, params![session, request.key_id, request.generation.0, expires])
    };
    if changed.map_err(storage)? == 1 { Ok(()) } else { Err(ErrorCode::NonceState.into()) }
}
