//! Creation and refresh of key shares, their activation, and the purge of old ones.

use super::{Node, find_policy, header, refused, stored_group};
use crate::{
    Hook, internal, storage,
    store::{GenerationData, KeyGroup, Tx},
};
use rusqlite::{OptionalExtension, params};
use secrecy::ExposeSecret;
use smpc_crypto::{
    CryptoError, Hash, SessionId, Suite,
    envelope::{
        ALL, ComplaintBody, Envelope, Header, Kind, NO_BASE, ReceiptBody, Round1Body, StateBody,
        transcript_hash,
    },
    frost::{self, KeyShare, Purpose, Round1Public, Round1Secret, Round2Secret},
    group::GroupPublic,
    identity::IdentityKey,
    pq::{self, PqKey},
    seal::{KemKey, Route, seal_share},
    secret_from, sha512,
};
use smpc_proto::{
    ApiError, ErrorCode, HexArray,
    generation::State,
    policy::Policy,
    wire::{
        self, CommitRequest, EnvelopeResponse, EnvelopeWire, EnvelopesResponse, FinalizeResponse,
        PackagesRequest, PurgeRequest, PurgeResponse, Round1Request,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

/// The largest number of open sessions of all key groups. REQ-DKG-045
const MAX_SESSIONS: usize = 16;

/// One creation or refresh. If it ends or expires, its secrets are overwritten with it.
pub(super) struct KeySession {
    session: SessionId,
    refresh: bool,
    base: Option<Hash>,
    request: Vec<u8>,
    own: Envelope,
    pub(super) expires: Instant,
    step: Step,
}

enum Step {
    Round1(Secrets<Round1Secret>),
    Round2 { secrets: Secrets<Round2Secret>, first: Vec<Envelope>, answer: Vec<EnvelopeWire> },
    Done,
}

/// The secrets that the suite needs.
struct Secrets<F> {
    frost: Option<(F, KemKey)>,
    pq: Option<PqKey>,
}

impl KeySession {
    pub(super) const fn blocks_signing(&self) -> bool {
        self.refresh && !matches!(self.step, Step::Done)
    }
}

const fn abort_code(refresh: bool) -> ErrorCode {
    if refresh { ErrorCode::RefreshAborted } else { ErrorCode::DkgAborted }
}

/// The fixed values of one session for the checks of its envelopes.
struct Context<'a> {
    policy: &'a Policy,
    identity: &'a IdentityKey,
    me: u16,
    session: SessionId,
    base: Option<Hash>,
}

impl Context<'_> {
    fn abort(&self) -> ApiError {
        ApiError::new(abort_code(self.base.is_some())).session(&self.session)
    }

    fn blame(&self, participant: u16) -> ApiError {
        self.abort().offender(Some(participant))
    }

    const fn suite(&self) -> Suite {
        self.policy.group.suite
    }

    fn sign(&self, kind: Kind, receiver: u16, body: Vec<u8>) -> Result<Envelope, ApiError> {
        let header = Header {
            session: self.session,
            receiver,
            base: self.base.unwrap_or(NO_BASE),
            ..header(self.policy, self.me, kind)
        };
        Envelope::sign(header, body, self.identity).map_err(internal)
    }

    /// Checks the signatures and every header field. REQ-DKG-027, REQ-SEC-012
    fn check(&self, kind: Kind, receiver: u16, envelope: &Envelope) -> Result<(), ApiError> {
        let header = &envelope.header;
        if header.session != self.session
            || header.base != self.base.unwrap_or(NO_BASE)
            || header.receiver != receiver
        {
            return Err(self.abort());
        }
        self.policy.group.check(kind, envelope).map_err(|_| self.abort())
    }

    /// Decodes a Round 1 body and checks that it has exactly the parts of the suite.
    fn round1_body(&self, envelope: &Envelope) -> Result<Round1Body, ApiError> {
        let blame = || self.blame(envelope.header.sender);
        let body = Round1Body::decode(&envelope.body).map_err(|_| blame())?;
        let create = self.base.is_none();
        // REQ-DKG-050: the library also accepts a second encoding of a key, so its presence is not enough.
        let valid = body.pq_public.as_ref().is_none_or(|key| pq::check_public(key).is_ok());
        let fits = valid
            && body.commitments.is_empty() != self.suite().has_frost()
            && body.kem.is_some() == self.suite().has_frost()
            && body.proof.is_some() == (self.suite().has_frost() && create)
            && body.pq_public.is_some() == (self.suite().has_pq() && create);
        if fits { Ok(body) } else { Err(blame()) }
    }
}

impl<H: Hook> Node<H> {
    /// Step 1: creates the secrets of this node and returns its signed public values.
    pub fn key_round1(
        &mut self,
        refresh: bool,
        request: &Round1Request,
    ) -> Result<EnvelopeResponse, ApiError> {
        let key_id = &request.key_id;
        let (policy, me) = find_policy(&self.policies, &self.identity, key_id, Some(&request.suite_id))?;
        let (group, session, base) =
            (&policy.group, request.session_id.0, request.base_generation.map(|base| base.0));
        if refresh != base.is_some() {
            return Err(ErrorCode::InvalidParams.into());
        }
        if (request.t, request.n, request.policy_hash.0) != (group.t, group.n, *group.policy_hash()) {
            return Err(ErrorCode::PolicyMismatch.into());
        }
        if refresh && !group.suite.has_frost() {
            return Err(ErrorCode::RefreshUnsupported.into());
        }
        let context = Context { policy, identity: &self.identity, me, session, base };
        let encoded = wire::encode(request)?;
        let now = Instant::now();
        self.key_sessions.retain(|_, session| session.expires > now);
        if let Some(open) = self.key_sessions.get(key_id) {
            match open.step {
                // REQ-DKG-042: a second envelope for one session would make this node look malicious.
                Step::Round1(_) | Step::Round2 { .. }
                    if open.session == session && open.request == encoded =>
                {
                    return Ok(EnvelopeResponse { envelope: (&open.own).into() });
                }
                Step::Done if refresh => {}
                Step::Done => return Err(ErrorCode::KeyExists.into()),
                Step::Round1(_) | Step::Round2 { .. } => return Err(ErrorCode::SessionLimit.into()),
            }
        }
        let open = self.key_sessions.values().filter(|session| !matches!(session.step, Step::Done)).count();
        if open >= MAX_SESSIONS {
            return Err(ErrorCode::SessionLimit.into());
        }

        let tx = self.store.begin()?;
        if refresh {
            stored_group(&tx, policy)?;
        }
        tx.generations(key_id)?.next_epoch(base).map_err(refused)?;
        let sql = "INSERT OR IGNORE INTO key_sessions(session_id, key_id) VALUES (?1, ?2)";
        if tx.tx.execute(sql, params![session, key_id]).map_err(storage)? != 1 {
            return Err(context.abort());
        }
        tx.commit()?;

        let mut body = Round1Body::default();
        let mut secrets = Secrets { frost: None, pq: None };
        if group.suite.has_frost() {
            let purpose = if refresh { Purpose::Refresh } else { Purpose::Create };
            let (secret, public) = frost::dkg_round1(purpose, me, group.t, group.n).map_err(internal)?;
            let kem = KemKey::generate().map_err(internal)?;
            body.commitments = public.commitments;
            body.proof = public.proof;
            body.kem = Some(kem.public().clone());
            secrets.frost = Some((secret, kem));
        }
        if group.suite.has_pq() && !refresh {
            let key = PqKey::generate().map_err(internal)?;
            body.pq_public = Some(key.public());
            secrets.pq = Some(key);
        }
        let own = context.sign(Kind::Round1, ALL, body.encode())?;
        let envelope = (&own).into();
        let expires = now + self.limits.key_session;
        let step = Step::Round1(secrets);
        let open = KeySession { session, refresh, base, request: encoded, own, expires, step };
        self.key_sessions.insert(key_id.clone(), open);
        Ok(EnvelopeResponse { envelope })
    }

    /// Takes the open session out of the table. The caller puts it back only if the step succeeds, so every
    /// fault aborts the session and drops its secrets.
    fn take_session(&mut self, refresh: bool, request: &PackagesRequest) -> Result<KeySession, ApiError> {
        let abort = || ApiError::new(abort_code(refresh)).session(&request.session_id.0);
        let open = self.key_sessions.get(&request.key_id).ok_or_else(abort)?;
        if open.session != request.session_id.0 || open.refresh != refresh {
            return Err(abort());
        }
        let open = self.key_sessions.remove(&request.key_id).ok_or_else(abort)?;
        if open.expires <= Instant::now() { Err(abort()) } else { Ok(open) }
    }

    /// Step 2: verifies the public values of all nodes and returns one sealed share for each peer.
    pub fn key_round2(
        &mut self,
        refresh: bool,
        request: &PackagesRequest,
    ) -> Result<EnvelopesResponse, ApiError> {
        find_policy(&self.policies, &self.identity, &request.key_id, Some(&request.suite_id))?;
        let open = self.take_session(refresh, request)?;
        let (policy, me) =
            find_policy(&self.policies, &self.identity, &request.key_id, Some(&request.suite_id))?;
        let context =
            Context { policy, identity: &self.identity, me, session: open.session, base: open.base };
        let received = wire::envelopes(&request.envelopes).map_err(|_| context.abort())?;
        let (secrets, first, answer) = match open.step {
            Step::Round1(secrets) => {
                let (secrets, answer) = verify_round1(&context, &open.own, secrets, &received)?;
                (secrets, received, answer)
            }
            // A repeated request gets the stored answer. A different set of envelopes aborts the session.
            Step::Round2 { secrets, first, answer } if first == received => (secrets, first, answer),
            Step::Round2 { .. } | Step::Done => return Err(context.abort()),
        };
        let envelopes = answer.clone();
        let step = Step::Round2 { secrets, first, answer };
        self.key_sessions.insert(request.key_id.clone(), KeySession { step, ..open });
        Ok(EnvelopesResponse { envelopes })
    }

    /// Step 3: verifies the received shares and stores the new generation as `PENDING`.
    pub fn key_finalize(
        &mut self,
        refresh: bool,
        request: &PackagesRequest,
    ) -> Result<FinalizeResponse, ApiError> {
        find_policy(&self.policies, &self.identity, &request.key_id, Some(&request.suite_id))?;
        if let Some(confirmation) = self.finished(request)? {
            return Ok(FinalizeResponse { confirmation: Some(confirmation), complaint: None });
        }
        let open = self.take_session(refresh, request)?;
        let (policy, me) =
            find_policy(&self.policies, &self.identity, &request.key_id, Some(&request.suite_id))?;
        let context =
            Context { policy, identity: &self.identity, me, session: open.session, base: open.base };
        let Step::Round2 { secrets, first, .. } = open.step else { return Err(context.abort()) };
        let received = wire::envelopes(&request.envelopes).map_err(|_| context.abort())?;
        for envelope in &received {
            context.check(Kind::Share, me, envelope)?;
        }
        let tx = self.store.begin()?;
        let base = match context.base {
            Some(base) => Some(load_share(&tx, policy, &base)?),
            None => None,
        };
        let result = compute_share(&context, &secrets, &first, &received, base)?;
        let (public, share) = match result {
            Ok(result) => result,
            Err(accused) => return complain(&context, &received, accused),
        };

        let id = transcript_hash(&first).map_err(|_| context.abort())?;
        let mut generations = tx.generations(&request.key_id)?;
        let epoch = generations.next_epoch(context.base).map_err(refused)?;
        generations.finalize(id, context.base).map_err(refused)?;
        let state = StateBody {
            epoch,
            group_key: public.group_key_hash(),
            package: public.package_hash(),
            transcript: id,
        };
        let confirmation = context.sign(Kind::Confirmation, ALL, state.encode())?;
        if !refresh {
            let group = KeyGroup {
                key_id: request.key_id.clone(),
                suite: context.suite(),
                t: policy.group.t,
                n: policy.group.n,
                participant: me,
                policy_hash: *policy.group.policy_hash(),
            };
            tx.put_group(&group, secrets.pq.as_ref().map(|key| key.seed().expose_secret().as_slice()))?;
        }
        tx.update_generations(&request.key_id, &generations)?;
        let data = GenerationData {
            id,
            base: context.base.unwrap_or(NO_BASE),
            session: context.session,
            epoch,
            group_key: public.group_key(),
            verifying_shares: serde_json::to_string(&wire::shares_to_wire(&public)).map_err(internal)?,
        };
        let share = share.as_ref().map(|share| share.secret.expose_secret().as_slice());
        tx.put_generation(&request.key_id, &data, State::Pending, false, share)?;
        tx.put_records(&request.key_id, &id, std::slice::from_ref(&confirmation))?;
        tx.tx
            .execute(
                "UPDATE key_sessions SET generation = ?2 WHERE session_id = ?1",
                params![context.session, id],
            )
            .map_err(storage)?;
        self.hook.at("crash-point/finalize-before");
        tx.commit()?;
        self.hook.at("crash-point/finalize-after");
        self.key_sessions.insert(request.key_id.clone(), KeySession { step: Step::Done, ..open });
        Ok(FinalizeResponse { confirmation: Some((&confirmation).into()), complaint: None })
    }

    /// Returns the stored confirmation if this session already finished, also after a restart. REQ-DKG-042
    fn finished(&mut self, request: &PackagesRequest) -> Result<Option<EnvelopeWire>, ApiError> {
        let tx = self.store.begin()?;
        let sql = "SELECT generation FROM key_sessions WHERE session_id = ?1 AND key_id = ?2";
        let row = tx.tx.query_row(sql, params![request.session_id.0, request.key_id], |row| row.get(0));
        let generation: Option<Option<Hash>> = row.optional().map_err(storage)?;
        match (generation.flatten(), tx.group(&request.key_id)?) {
            (Some(generation), Some(group)) => tx.own_record(&group, &generation, Kind::Confirmation),
            _ => Ok(None),
        }
    }

    /// Step 4: makes a generation `ACTIVE` after all nodes confirmed it. REQ-DKG-032, 033, REQ-REFR-008, 026
    pub fn key_commit(
        &mut self,
        refresh: bool,
        request: &CommitRequest,
    ) -> Result<EnvelopeResponse, ApiError> {
        let key_id = &request.key_id;
        let (policy, me) = find_policy(&self.policies, &self.identity, key_id, Some(&request.suite_id))?;
        let abort = |_| ApiError::from(abort_code(refresh));
        let confirmations = wire::envelopes(&request.confirmations).map_err(abort)?;
        let agreement = policy.group.agreement(Kind::Confirmation, &confirmations).map_err(abort)?;
        let base = Some(agreement.base).filter(|base| *base != NO_BASE);
        if base.is_some() != refresh {
            return Err(ErrorCode::InvalidParams.into());
        }
        let context = Context { policy, identity: &self.identity, me, session: agreement.session, base };
        let id = agreement.state.transcript;
        let tx = self.store.begin()?;
        let group = stored_group(&tx, policy)?;
        let mut generations = tx.generations(key_id)?;
        let new = generations.commit(id).map_err(refused)?;
        let own = tx.own_record(&group, &id, Kind::Confirmation)?.ok_or(ErrorCode::Internal)?;
        let own = Envelope::try_from(&own).map_err(internal)?;
        if own.header.session != agreement.session
            || own.header.base != agreement.base
            || own.body != agreement.state.encode()
        {
            return Err(context.abort());
        }
        if !new && let Some(envelope) = tx.own_record(&group, &id, Kind::Activation)? {
            return Ok(EnvelopeResponse { envelope });
        }
        let activation = context.sign(Kind::Activation, ALL, agreement.state.encode())?;
        tx.update_generations(key_id, &generations)?;
        tx.put_records(key_id, &id, &confirmations)?;
        tx.put_records(key_id, &id, std::slice::from_ref(&activation))?;
        self.hook.at("crash-point/commit-before");
        tx.commit()?;
        self.hook.at("crash-point/commit-after");
        self.key_sessions.retain(|key, session| key != key_id || !matches!(session.step, Step::Done));
        Ok(EnvelopeResponse { envelope: (&activation).into() })
    }

    /// Deletes every `RETIRED` share. All nodes must have activated and backed up the new one. REQ-REFR-018
    pub fn key_purge(&mut self, request: &PurgeRequest) -> Result<PurgeResponse, ApiError> {
        let key_id = &request.key_id;
        let (policy, _) = find_policy(&self.policies, &self.identity, key_id, Some(&request.suite_id))?;
        let invalid = |_| ApiError::from(ErrorCode::InvalidParams);
        let activations = wire::envelopes(&request.activations).map_err(invalid)?;
        let agreement = policy.group.agreement(Kind::Activation, &activations).map_err(invalid)?;
        let id = agreement.state.transcript;
        let receipts = wire::envelopes(&request.receipts).map_err(invalid)?;
        if !receipts.iter().map(|receipt| receipt.header.sender).eq(1..=policy.group.n) {
            return Err(ErrorCode::BackupRequired.into());
        }
        for receipt in &receipts {
            policy.group.check(Kind::Receipt, receipt).map_err(invalid)?;
            if !ReceiptBody::decode(&receipt.body).map_err(invalid)?.0.contains(&id) {
                return Err(ErrorCode::BackupRequired.into());
            }
        }
        let tx = self.store.begin()?;
        stored_group(&tx, policy)?;
        let mut generations = tx.generations(key_id)?;
        let removed = generations.purge(id).map_err(refused)?;
        tx.update_generations(key_id, &generations)?;
        tx.put_records(key_id, &id, &activations)?;
        self.hook.at("crash-point/purge-before");
        tx.commit()?;
        self.hook.at("crash-point/purge-after");
        // A repeated purge runs this step again, so a crash before it leaves no old share in the log.
        self.store.truncate_log()?;
        Ok(PurgeResponse { key_id: key_id.clone(), generation: HexArray(id), removed })
    }
}

/// Loads one share with its public data and checks that they match.
pub(super) fn load_share(
    tx: &Tx<'_>,
    policy: &Policy,
    id: &Hash,
) -> Result<(GroupPublic, KeyShare), ApiError> {
    let group = stored_group(tx, policy)?;
    let public = tx.generation(&group.key_id, id)?.public(&group)?;
    let secret = secret_from(tx.share(&group.key_id, id)?.expose_secret()).map_err(internal)?;
    let frost = public.frost.clone().ok_or(ErrorCode::Internal)?;
    let share = KeyShare::new(group.participant, secret, frost).map_err(internal)?;
    Ok((public, share))
}

type Round2Result = (Secrets<Round2Secret>, Vec<EnvelopeWire>);

/// Refuses two equal ML-DSA-65 keys. A node can name the participant that repeats its own key. If two others have the
/// same one, then nobody can know which of them copied it. REQ-DKG-049
fn distinct_keys(context: &Context<'_>, bodies: &BTreeMap<u16, Round1Body>) -> Result<(), ApiError> {
    let keys: BTreeMap<u16, &Vec<u8>> =
        bodies.iter().filter_map(|(id, body)| Some((*id, body.pq_public.as_ref()?))).collect();
    let own = keys.get(&context.me);
    if let Some((copy, _)) = keys.iter().find(|(id, key)| **id != context.me && Some(*key) == own) {
        return Err(context.blame(*copy));
    }
    let distinct: BTreeSet<_> = keys.values().collect();
    if distinct.len() == keys.len() { Ok(()) } else { Err(context.abort()) }
}

/// Checks the complete Round 1 set and seals one share for each peer.
fn verify_round1(
    context: &Context<'_>,
    own: &Envelope,
    secrets: Secrets<Round1Secret>,
    received: &[Envelope],
) -> Result<Round2Result, ApiError> {
    let group = &context.policy.group;
    if !received.iter().map(|envelope| envelope.header.sender).eq(1..=group.n) || !received.contains(own) {
        return Err(context.abort());
    }
    let mut bodies = BTreeMap::new();
    for envelope in received {
        context.check(Kind::Round1, ALL, envelope)?;
        bodies.insert(envelope.header.sender, context.round1_body(envelope)?);
    }
    distinct_keys(context, &bodies)?;
    let Some((secret, kem)) = secrets.frost else {
        return Ok((Secrets { frost: None, pq: secrets.pq }, vec![]));
    };
    bodies.remove(&context.me);
    let peers = bodies
        .iter()
        .map(|(id, body)| (*id, Round1Public { commitments: body.commitments.clone(), proof: body.proof }));
    let (secret, shares) = frost::dkg_round2(secret, &peers.collect()).map_err(|error| match error {
        CryptoError::BadCommitment(id) => context.blame(id),
        _ => context.abort(),
    })?;
    let mut answer = Vec::new();
    for (receiver, share) in &shares {
        let key = bodies.get(receiver).and_then(|body| body.kem.as_ref()).ok_or(ErrorCode::Internal)?;
        let route = Route { session: &context.session, sender: context.me, receiver: *receiver };
        let sealed = seal_share(key, route, share).map_err(|_| context.blame(*receiver))?;
        answer.push((&context.sign(Kind::Share, *receiver, sealed)?).into());
    }
    Ok((Secrets { frost: Some((secret, kem)), pq: secrets.pq }, answer))
}

/// The public data and the own share, or the participant with a bad share.
type ShareResult = Result<(GroupPublic, Option<KeyShare>), u16>;

fn compute_share(
    context: &Context<'_>,
    secrets: &Secrets<Round2Secret>,
    first: &[Envelope],
    received: &[Envelope],
    base: Option<(GroupPublic, KeyShare)>,
) -> Result<ShareResult, ApiError> {
    let group = &context.policy.group;
    let senders = received.iter().map(|envelope| envelope.header.sender);
    let share = match &secrets.frost {
        None if received.is_empty() => None,
        Some((secret, kem)) if senders.eq((1..=group.n).filter(|id| *id != context.me)) => {
            let mut shares = BTreeMap::new();
            for envelope in received {
                let sender = envelope.header.sender;
                let route = Route { session: &context.session, sender, receiver: context.me };
                match kem.open_share(route, &envelope.body) {
                    Ok(share) => drop(shares.insert(sender, share)),
                    Err(_) => return Ok(Err(sender)),
                }
            }
            match frost::dkg_finalize(secret, &shares, base.as_ref().map(|(_, share)| share)) {
                Ok(share) => Some(share),
                Err(CryptoError::BadShare(sender)) => return Ok(Err(sender)),
                Err(_) => return Err(context.abort()),
            }
        }
        _ => return Err(context.abort()),
    };
    let mut keys = BTreeMap::new();
    match base {
        // REQ-REFR-012: a refresh changes no PQ key.
        Some((public, _)) => keys = public.pq,
        None => {
            for envelope in first {
                if let Some(key) = context.round1_body(envelope)?.pq_public {
                    keys.insert(envelope.header.sender, key);
                }
            }
        }
    }
    let frost = share.as_ref().map(|share| share.public.clone());
    let public = GroupPublic::new(group.suite, group.t, group.n, frost, keys).map_err(|_| context.abort())?;
    Ok(Ok((public, share)))
}

/// Accuses the sender of a bad share. The session has already ended. REQ-DKG-016
fn complain(
    context: &Context<'_>,
    received: &[Envelope],
    accused: u16,
) -> Result<FinalizeResponse, ApiError> {
    let bad =
        received.iter().find(|envelope| envelope.header.sender == accused).ok_or(ErrorCode::Internal)?;
    let body = ComplaintBody { accused, evidence: sha512(&bad.signed_bytes()) };
    let complaint = context.sign(Kind::Complaint, ALL, body.encode())?;
    Ok(FinalizeResponse { confirmation: None, complaint: Some((&complaint).into()) })
}
