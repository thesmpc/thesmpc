//! The coordinator side of every session. The coordinator product, the tools, and the tests share it.
//!
//! Nothing here is trusted by a signer node or by a client. An error of this code can stop a session, but
//! it cannot produce a wrong key or a signature without approvals.

use crate::{
    ApiError, ErrorCode, Hex, HexArray,
    client::{CallError, Endpoint, Link},
    generation::State,
    proof::{Agreement, Group},
    wire::{
        self, CommitRequest, CommitWire, EnvelopeResponse, EnvelopeWire, EnvelopesResponse, FinalizeResponse,
        GenerationWire, KeyRecord, KeyStatusResponse, PackagesRequest, PurgeRequest, PurgeResponse,
        Round1Request, SignAbortRequest, SignAbortResponse, SignRound1Request, SignRound2Request,
        SignRound2Response, SignatureRecord,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use smpc_crypto::{
    CryptoError, Hash, SessionId, Suite,
    encoding::{signing_payload, to_hex},
    envelope::{self, ALL, ComplaintBody, Envelope, HeldGeneration, Kind, NO_BASE, StateBody, StatusBody},
    frost::{self, CommitPair},
    group::{self, GroupPublic},
    pq, random_bytes, sha512,
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tokio::{task::JoinSet, time::timeout};

/// The default time limit of one creation or refresh. REQ-DKG-036
pub const KEY_SESSION_LIMIT: Duration = Duration::from_secs(60);
/// The time limit of one signing session. REQ-SIGN-003
pub const SIGN_SESSION_LIMIT: Duration = Duration::from_secs(30);
/// How long a failed session waits for the answers to its abort requests.
const ABORT_LIMIT: Duration = Duration::from_secs(2);

/// Durable storage of the confirmations of a new generation. REQ-REFR-014
pub trait Store: Send + Sync {
    /// Returns only after the confirmations are on the disk.
    fn save(&self, key_id: &str, confirmations: &[EnvelopeWire]) -> Result<(), ApiError>;
}

/// All signer nodes of one key group, in the order of their participant IDs.
pub struct Fleet {
    group: Arc<Group>,
    endpoints: Vec<Endpoint>,
    /// The idle connections. A time limit drops the connection of each request that is still open.
    links: BTreeMap<u16, Link>,
    /// The participants that have not answered the current requests.
    busy: BTreeSet<u16>,
    key_limit: Duration,
    sign_limit: Duration,
    failed: BTreeSet<u16>,
    /// The participants that hold a nonce pair for the current signing session.
    committed: BTreeSet<u16>,
    /// True while a signer node can have used the tokens of the current signing session.
    used: bool,
}

/// The verified status of one signer node.
#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub id: u16,
    pub status: StatusBody,
    pub envelope: EnvelopeWire,
    pub generations: Vec<GenerationWire>,
    pub receipt: Option<EnvelopeWire>,
}

/// The fixed values of one creation or refresh.
struct Step {
    session: SessionId,
    base: Option<Hash>,
}

/// One statement of each signer node, and what all of them say.
struct Statements {
    list: Vec<EnvelopeWire>,
    agreement: Agreement,
}

/// A generation that all signer nodes confirmed, and the participants that can sign with it.
struct Proven {
    confirmations: Statements,
    holders: Vec<u16>,
}

impl Proven {
    const fn id(&self) -> Hash {
        self.confirmations.agreement.state.transcript
    }
}

/// The state of a key group after a purge request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purged {
    pub generation: Hash,
    /// The signer nodes that need a backup first. If the list is not empty, nothing was purged.
    pub backups_missing: Vec<String>,
}

/// Limits what a signer node can claim in an error. It cannot prove the fault of another participant, so its
/// accusation becomes a dispute that names both. The other fields are for the coordinator alone to fill.
fn relayed(id: u16, error: &ApiError) -> ApiError {
    let code = match error.code {
        ErrorCode::Cheater | ErrorCode::ClientForbidden | ErrorCode::SignatureNotFound => ErrorCode::Internal,
        code => code,
    };
    let accused = error.offending_participant.filter(|accused| *accused != id);
    ApiError {
        disputed_participants: accused.map_or(vec![], |accused| vec![id, accused]),
        ..ApiError::new(code)
    }
}

impl Step {
    const fn refresh(&self) -> bool {
        self.base.is_some()
    }

    fn abort(&self) -> ApiError {
        let code = if self.refresh() { ErrorCode::RefreshAborted } else { ErrorCode::DkgAborted };
        ApiError::new(code).session(&self.session)
    }

    /// Ends the session because of one signer node. REQ-DKG-051
    fn fault(&self, id: u16) -> ApiError {
        self.abort().offender(Some(id))
    }

    /// Checks that signer node `id` made this statement for this session and step.
    fn check(
        &self,
        group: &Group,
        id: u16,
        kind: Kind,
        receiver: u16,
        wire: &EnvelopeWire,
    ) -> Result<Envelope, ApiError> {
        let envelope = Envelope::try_from(wire).map_err(|_| self.fault(id))?;
        let header = &envelope.header;
        let fits = (header.sender, header.receiver) == (id, receiver)
            && header.session == self.session
            && header.base == self.base.unwrap_or(NO_BASE)
            && group.check(kind, &envelope).is_ok();
        if fits { Ok(envelope) } else { Err(self.fault(id)) }
    }
}

/// Names both participants of a complaint, because nobody else can know which of them is at fault. REQ-DKG-035
///
/// A complaint is about one sealed share that this participant received. Without this share only the sender of the
/// complaint is at fault. REQ-DKG-051
fn disputed(
    group: &Group,
    step: &Step,
    id: u16,
    complaint: &EnvelopeWire,
    received: &[Envelope],
) -> ApiError {
    let envelope = match step.check(group, id, Kind::Complaint, ALL, complaint) {
        Ok(envelope) => envelope,
        Err(error) => return error,
    };
    let share = ComplaintBody::decode(&envelope.body).ok().and_then(|body| {
        let share = received.iter().find(|share| share.header.sender == body.accused)?;
        (sha512(&share.signed_bytes()) == body.evidence).then_some(body.accused)
    });
    match share {
        Some(accused) => ApiError { disputed_participants: vec![id, accused], ..step.abort() },
        None => step.fault(id),
    }
}

fn path(refresh: bool, step: &str) -> String {
    format!("/internal/{}/{step}", if refresh { "refresh" } else { "init" })
}

impl NodeStatus {
    fn held(&self, generation: &Hash) -> Option<&HeldGeneration> {
        self.status.held.iter().find(|held| held.id == *generation)
    }

    fn record(&self, generation: &Hash) -> Option<&GenerationWire> {
        self.generations.iter().find(|record| record.generation.0 == *generation)
    }

    fn state(&self, generation: &Hash) -> Option<State> {
        self.held(generation).and_then(|held| State::from_number(held.state))
    }
}

impl Fleet {
    /// `endpoints` has one entry for each participant, in order.
    #[must_use]
    pub fn new(group: Arc<Group>, endpoints: impl IntoIterator<Item = Endpoint>) -> Self {
        Self {
            group,
            endpoints: endpoints.into_iter().collect(),
            links: BTreeMap::new(),
            busy: BTreeSet::new(),
            key_limit: KEY_SESSION_LIMIT,
            sign_limit: SIGN_SESSION_LIMIT,
            failed: BTreeSet::new(),
            committed: BTreeSet::new(),
            used: false,
        }
    }

    /// Sets another time limit for a creation or a refresh. Signer nodes end these sessions after 60 seconds.
    #[must_use]
    pub const fn key_limit(mut self, limit: Duration) -> Self {
        self.key_limit = limit;
        self
    }

    /// Sets another time limit for a signing session. Only tests use another one.
    #[must_use]
    pub const fn sign_limit(mut self, limit: Duration) -> Self {
        self.sign_limit = limit;
        self
    }

    /// Calls the given participants at the same time and returns their answers in the same order.
    async fn call<T, B>(&mut self, calls: Vec<(u16, String, Option<B>)>) -> Vec<(u16, Result<T, CallError>)>
    where
        T: DeserializeOwned + Send + 'static,
        B: Serialize + Send + Sync + 'static,
    {
        let order: Vec<_> = calls.iter().map(|(id, _, _)| *id).collect();
        let mut tasks = JoinSet::new();
        self.busy.clear();
        for (id, path, body) in calls {
            let endpoint = usize::from(id).checked_sub(1).and_then(|at| self.endpoints.get(at));
            let Some(endpoint) = endpoint.filter(|_| self.busy.insert(id)) else { continue };
            // After a time limit the participant gets a new connection. REQ-DKG-052
            let mut link = self.links.remove(&id).unwrap_or_else(|| Link::new(endpoint.clone()));
            tasks.spawn(async move {
                let answer = match body {
                    Some(body) => link.post(&path, &body).await,
                    None => link.get(&path).await,
                };
                (id, link, answer)
            });
        }
        let mut answers = BTreeMap::new();
        while let Some(done) = tasks.join_next().await {
            let Ok((id, link, answer)) = done else { continue };
            self.links.insert(id, link);
            self.busy.remove(&id);
            let answer = answer.map_err(|error| match error {
                CallError::Api(error) => CallError::Api(relayed(id, &error)),
                CallError::Unreachable => CallError::Unreachable,
            });
            answers.insert(id, answer);
        }
        order.into_iter().map(|id| (id, answers.remove(&id).unwrap_or(Err(CallError::Unreachable)))).collect()
    }

    /// Calls all participants and needs an answer from each one.
    async fn call_all<T, B>(&mut self, path: &str, body: impl Fn(u16) -> B) -> Result<Vec<T>, ApiError>
    where
        T: DeserializeOwned + Send + 'static,
        B: Serialize + Send + Sync + 'static,
    {
        let calls = (1..=self.group.n).map(|id| (id, path.to_owned(), Some(body(id)))).collect();
        let answers = self.call(calls).await;
        // A statement of a signer node explains more than a missing answer, and one with names explains the most.
        let errors = answers.iter().filter_map(|(_, answer)| match answer {
            Err(CallError::Api(error)) => Some(error),
            _ => None,
        });
        let reason = errors.min_by_key(|error| error.disputed_participants.is_empty()).cloned();
        let answers = answers.into_iter().map(|(_, answer)| answer).collect::<Result<_, _>>();
        answers.map_err(|error| reason.unwrap_or_else(|| error.into()))
    }

    /// Reads and verifies the status of every reachable signer node.
    pub async fn statuses(&mut self, nonce: &[u8; 32]) -> Vec<NodeStatus> {
        let all: Vec<_> = (1..=self.group.n).collect();
        self.statuses_of(&all, nonce).await
    }

    /// Reads and verifies the status of these signer nodes. The others get no request. REQ-TOOL-014
    pub async fn statuses_of(&mut self, ids: &[u16], nonce: &[u8; 32]) -> Vec<NodeStatus> {
        let path = format!("/internal/keys/{}?nonce={}", self.group.key_id, to_hex(nonce));
        let calls = ids.iter().map(|id| (*id, path.clone(), None::<Value>)).collect();
        let answers = self.call::<KeyStatusResponse, _>(calls).await;
        let mut statuses = Vec::new();
        for (id, answer) in answers {
            let Ok(answer) = answer else { continue };
            if let Ok(status) = check_status(&self.group, id, nonce, &answer.status) {
                let (envelope, generations, receipt) = (answer.status, answer.generations, answer.receipt);
                statuses.push(NodeStatus { id, status, envelope, generations, receipt });
            }
        }
        statuses
    }

    async fn all_statuses(&mut self) -> Result<Vec<NodeStatus>, ApiError> {
        let nonce = random_bytes().map_err(|_| ErrorCode::Internal)?;
        let statuses = self.statuses(&nonce).await;
        if statuses.len() == usize::from(self.group.n) {
            Ok(statuses)
        } else {
            Err(ErrorCode::SignersUnavailable.into())
        }
    }

    /// Creates the key group.
    pub async fn create(&mut self, session: &SessionId, store: &dyn Store) -> Result<KeyRecord, ApiError> {
        self.run_session(session, None, store).await
    }

    /// Replaces all key shares. The group key stays the same.
    pub async fn refresh(&mut self, session: &SessionId, store: &dyn Store) -> Result<KeyRecord, ApiError> {
        if self.group.suite == Suite::PqQuorum {
            return Err(ErrorCode::RefreshUnsupported.into());
        }
        let statuses = self.settle(store).await?;
        let mut common = self.proven(&statuses);
        common.retain(|proven| proven.holders.len() == statuses.len());
        if common.is_empty() {
            return Err(ErrorCode::KeyNotActive.into());
        }
        let backed_up =
            |id: &Hash| statuses.iter().all(|status| status.held(id).is_some_and(|held| held.backed_up));
        let base = common.iter().map(Proven::id).find(|id| backed_up(id)).ok_or(ErrorCode::BackupRequired)?;
        self.run_session(session, Some(base), store).await
    }

    async fn run_session(
        &mut self,
        session: &SessionId,
        base: Option<Hash>,
        store: &dyn Store,
    ) -> Result<KeyRecord, ApiError> {
        let limit = self.key_limit;
        let step = Step { session: *session, base };
        let steps = async {
            let confirmations = self.new_generation(&step).await?;
            store.save(&self.group.key_id, &confirmations.list)?;
            let activations = self.commit(&step, &confirmations).await?;
            self.collect(&step, confirmations, activations).await
        };
        match timeout(limit, steps).await {
            Ok(result) => result
                .map_err(|error| if error.session_id.is_none() { error.session(session) } else { error }),
            Err(_) => Err(step.abort()),
        }
    }

    /// Runs the first three steps and returns the `n` equal confirmations.
    async fn new_generation(&mut self, step: &Step) -> Result<Statements, ApiError> {
        let (group, refresh) = (Arc::clone(&self.group), step.refresh());
        let request = Round1Request {
            session_id: HexArray(step.session),
            key_id: group.key_id.clone(),
            suite_id: group.suite.id().to_owned(),
            t: group.t,
            n: group.n,
            policy_hash: HexArray(*group.policy_hash()),
            base_generation: step.base.map(HexArray),
        };
        let packages = |envelopes| PackagesRequest {
            session_id: HexArray(step.session),
            key_id: group.key_id.clone(),
            suite_id: group.suite.id().to_owned(),
            envelopes,
        };
        let answers: Vec<EnvelopeResponse> =
            self.call_all(&path(refresh, "round1"), |_| request.clone()).await?;
        let mut first = Vec::new();
        for (id, answer) in (1..).zip(&answers) {
            first.push(step.check(&group, id, Kind::Round1, ALL, &answer.envelope)?);
        }
        let list = wire::to_wire(&first);
        let answers: Vec<EnvelopesResponse> =
            self.call_all(&path(refresh, "round2"), |_| packages(list.clone())).await?;

        let mut mail = BTreeMap::<u16, Vec<Envelope>>::new();
        for (id, answer) in (1..).zip(&answers) {
            // The sealed shares stand in the order of their receivers. The suite ML-DSA-65 has none.
            let receivers: Vec<_> =
                (1..=group.n).filter(|receiver| group.suite.has_frost() && *receiver != id).collect();
            if answer.envelopes.len() != receivers.len() {
                return Err(step.fault(id));
            }
            for (receiver, envelope) in receivers.into_iter().zip(&answer.envelopes) {
                let envelope = step.check(&group, id, Kind::Share, receiver, envelope)?;
                mail.entry(receiver).or_default().push(envelope);
            }
        }
        let shares = |id| packages(mail.get(&id).map(wire::to_wire).unwrap_or_default());
        let answers: Vec<FinalizeResponse> = self.call_all(&path(refresh, "finalize"), shares).await?;
        let transcript = envelope::transcript_hash(&first).map_err(|_| ErrorCode::Internal)?;
        let mut confirmations = Vec::new();
        for (id, answer) in (1..).zip(&answers) {
            let confirmation = match (&answer.confirmation, &answer.complaint) {
                (Some(confirmation), None) => {
                    step.check(&group, id, Kind::Confirmation, ALL, confirmation)?
                }
                (None, Some(complaint)) => {
                    let received = mail.get(&id).map(Vec::as_slice).unwrap_or_default();
                    return Err(disputed(&group, step, id, complaint, received));
                }
                _ => return Err(step.fault(id)),
            };
            if !StateBody::decode(&confirmation.body).is_ok_and(|state| state.transcript == transcript) {
                return Err(step.fault(id));
            }
            confirmations.push(confirmation);
        }
        // Each one fits, so if they differ then nobody can know who is right.
        let agreement = group.agreement(Kind::Confirmation, &confirmations).map_err(|_| step.abort())?;
        Ok(Statements { list: wire::to_wire(&confirmations), agreement })
    }

    async fn commit(
        &mut self,
        step: &Step,
        confirmations: &Statements,
    ) -> Result<Vec<EnvelopeWire>, ApiError> {
        let request = self.commit_request(&confirmations.list);
        let answers: Vec<EnvelopeResponse> =
            self.call_all(&path(step.refresh(), "commit"), |_| request.clone()).await?;
        for (id, answer) in (1..).zip(&answers) {
            let activation = step.check(&self.group, id, Kind::Activation, ALL, &answer.envelope)?;
            if activation.body != confirmations.agreement.state.encode() {
                return Err(step.fault(id));
            }
        }
        Ok(answers.into_iter().map(|answer| answer.envelope).collect())
    }

    fn commit_request(&self, confirmations: &[EnvelopeWire]) -> CommitRequest {
        CommitRequest {
            key_id: self.group.key_id.clone(),
            suite_id: self.group.suite.id().to_owned(),
            confirmations: confirmations.to_vec(),
        }
    }

    /// Builds the key record from the public data of the signer nodes and verifies it as a client does.
    async fn collect(
        &mut self,
        step: &Step,
        confirmations: Statements,
        activations: Vec<EnvelopeWire>,
    ) -> Result<KeyRecord, ApiError> {
        let nonce = random_bytes().map_err(|_| ErrorCode::Internal)?;
        let statuses = self.statuses(&nonce).await;
        let generation = confirmations.agreement.state.transcript;
        self.proven_record(&statuses, &generation, &confirmations.list, &activations)
            .ok_or_else(|| step.abort())
    }

    /// Finds the public data of a generation that its statements prove. One signer node can send other data.
    fn proven_record(
        &self,
        statuses: &[NodeStatus],
        generation: &Hash,
        confirmations: &[EnvelopeWire],
        activations: &[EnvelopeWire],
    ) -> Option<KeyRecord> {
        statuses.iter().filter_map(|status| status.record(generation)).find_map(|data| {
            let record = KeyRecord {
                key_id: self.group.key_id.clone(),
                suite_id: self.group.suite.id().to_owned(),
                t: self.group.t,
                n: self.group.n,
                key_epoch: data.key_epoch,
                generation: data.generation,
                group_key: data.group_key.clone(),
                verifying_shares: data.verifying_shares.clone(),
                policy_hash: HexArray(*self.group.policy_hash()),
                confirmations: confirmations.to_vec(),
                activations: activations.to_vec(),
            };
            self.group.verify_record(&record).is_ok().then_some(record)
        })
    }

    /// Finishes interrupted sessions: every generation that all signer nodes hold becomes active everywhere.
    /// REQ-REFR-015
    pub async fn settle(&mut self, store: &dyn Store) -> Result<Vec<NodeStatus>, ApiError> {
        let statuses = self.all_statuses().await?;
        // Every signer node must hold the generation, so the shortest list contains all candidates.
        let lists = statuses.iter().map(|status| &status.status.held);
        let candidates: BTreeSet<Hash> =
            lists.min_by_key(|held| held.len()).into_iter().flatten().map(|held| held.id).collect();
        let mut changed = false;
        for generation in &candidates {
            let states: Vec<_> = statuses.iter().filter_map(|status| status.state(generation)).collect();
            if states.len() != statuses.len() || !states.contains(&State::Pending) {
                continue;
            }
            let Some(confirmations) = self.gather(&statuses, generation, Kind::Confirmation) else {
                continue;
            };
            store.save(&self.group.key_id, &confirmations.list)?;
            let request = self.commit_request(&confirmations.list);
            let refresh = confirmations.agreement.base != NO_BASE;
            let pending = statuses.iter().filter(|status| status.state(generation) == Some(State::Pending));
            let calls =
                pending.map(|status| (status.id, path(refresh, "commit"), Some(request.clone()))).collect();
            self.call::<EnvelopeResponse, _>(calls).await;
            changed = true;
        }
        if changed { self.all_statuses().await } else { Ok(statuses) }
    }

    /// Finds statements in which all signer nodes say the same about a generation.
    ///
    /// The lists are not signed, so one signer node can add anything. A statement that fails its check is skipped.
    /// Valid statements with another session, base or content are kept apart, so they never replace the right one.
    /// REQ-REFR-030
    fn gather(&self, statuses: &[NodeStatus], generation: &Hash, kind: Kind) -> Option<Statements> {
        let mut found = BTreeMap::<_, BTreeMap<u16, Envelope>>::new();
        for record in statuses.iter().filter_map(|status| status.record(generation)) {
            let list = if kind == Kind::Confirmation { &record.confirmations } else { &record.activations };
            // An honest signer node stores one statement of each participant.
            for wire in list.iter().take(usize::from(self.group.n)) {
                let Ok(envelope) = Envelope::try_from(wire) else { continue };
                let header = &envelope.header;
                let state = StateBody::decode(&envelope.body);
                if header.receiver != ALL || !state.is_ok_and(|state| state.transcript == *generation) {
                    continue;
                }
                let set = found.entry((header.session, header.base, envelope.body.clone())).or_default();
                if !set.contains_key(&header.sender) && self.group.check(kind, &envelope).is_ok() {
                    set.insert(header.sender, envelope);
                }
            }
        }
        found.into_values().find_map(|set| {
            let list: Vec<_> = set.into_values().collect();
            let agreement = self.group.agreement(kind, &list).ok()?;
            Some(Statements { list: wire::to_wire(&list), agreement })
        })
    }

    /// Lists the generations that at least `t` signer nodes can sign with and that all `n` confirmed, the newest first.
    fn proven(&self, statuses: &[NodeStatus]) -> Vec<Proven> {
        let mut holders = BTreeMap::<Hash, BTreeSet<u16>>::new();
        for status in statuses {
            for held in &status.status.held {
                if matches!(State::from_number(held.state), Some(State::Active | State::Retired)) {
                    holders.entry(held.id).or_default().insert(status.id);
                }
            }
        }
        holders.retain(|_, holders| holders.len() >= usize::from(self.group.t));
        let mut proven: Vec<_> = holders
            .into_iter()
            .filter_map(|(id, holders)| {
                let confirmations = self.gather(statuses, &id, Kind::Confirmation)?;
                Some(Proven { confirmations, holders: holders.into_iter().collect() })
            })
            .collect();
        proven.sort_by_key(|proven| Reverse(proven.confirmations.agreement.state.epoch));
        proven
    }

    /// Selects the newest generation that at least `t` of these signer nodes can sign with.
    ///
    /// All `n` nodes signed the confirmations, so they prove the public data, even if a node is not reachable.
    /// `group_key` is the key that the caller already trusts. A refresh never changes it.
    #[must_use]
    pub fn select(&self, statuses: &[NodeStatus], group_key: &[u8]) -> Option<Selection> {
        self.proven(statuses).into_iter().find_map(|proven| {
            let (id, agreement) = (proven.id(), &proven.confirmations.agreement);
            let epoch = agreement.state.epoch;
            let public = statuses.iter().filter_map(|status| status.record(&id)).find_map(|data| {
                let (key, shares) = (&data.group_key, &data.verifying_shares);
                self.group.confirmed(epoch, &id, key, shares, agreement).ok()
            })?;
            let holders = proven.holders;
            (public.group_key() == group_key).then_some(Selection { public, generation: id, epoch, holders })
        })
    }

    /// Rebuilds the newest key record that all signer nodes prove. REQ-ARCH-031
    pub async fn import(&mut self, store: &dyn Store) -> Result<KeyRecord, ApiError> {
        let statuses = self.settle(store).await?;
        let record = self.proven(&statuses).into_iter().find_map(|proven| {
            let activations = self.gather(&statuses, &proven.id(), Kind::Activation)?;
            self.proven_record(&statuses, &proven.id(), &proven.confirmations.list, &activations.list)
        });
        record.ok_or_else(|| ErrorCode::KeyNotActive.into())
    }

    /// Names the signer nodes whose newest backup does not contain this generation. REQ-REFR-028
    #[must_use]
    pub fn backups_missing(&self, statuses: &[NodeStatus], generation: &Hash) -> Vec<String> {
        let covered = |id| {
            let status = statuses.iter().find(|status| status.id == id);
            status.is_some_and(|status| {
                status.receipt.is_some() && status.held(generation).is_some_and(|held| held.backed_up)
            })
        };
        let members = (1..).zip(self.group.members());
        members.filter(|(id, _)| !covered(*id)).map(|(_, member)| member.name.clone()).collect()
    }

    /// Deletes the former shares if every signer node has a backup of the active generation.
    pub async fn purge(&mut self, store: &dyn Store) -> Result<Purged, ApiError> {
        let statuses = self.settle(store).await?;
        let active = |status: &NodeStatus| {
            let held = status.status.held.iter().find(|held| held.state == State::Active.number());
            held.map(|held| held.id)
        };
        let generation = statuses.first().and_then(active).ok_or(ErrorCode::KeyNotActive)?;
        if statuses.iter().any(|status| active(status) != Some(generation)) {
            return Err(ErrorCode::EpochMismatch.into());
        }
        let backups_missing = self.backups_missing(&statuses, &generation);
        if backups_missing.is_empty() {
            let receipts = statuses.iter().filter_map(|status| status.receipt.clone()).collect();
            let activations =
                self.gather(&statuses, &generation, Kind::Activation).ok_or(ErrorCode::EpochMismatch)?;
            let request = PurgeRequest {
                key_id: self.group.key_id.clone(),
                suite_id: self.group.suite.id().to_owned(),
                activations: activations.list,
                receipts,
            };
            self.call_all::<PurgeResponse, _>("/internal/refresh/purge", |_| request.clone()).await?;
        }
        Ok(Purged { generation, backups_missing })
    }

    /// Runs one signing session and verifies the result.
    ///
    /// `before_round2` runs before any signer node sees a token. The coordinator records the tokens there.
    pub async fn sign(
        &mut self,
        session: &SessionId,
        key: &SigningKey<'_>,
        digest: &[u8],
        tokens: &[String],
        candidates: &[u16],
        before_round2: impl FnOnce(&[u16]) -> Result<(), ApiError> + Send,
    ) -> Result<SignatureRecord, ApiError> {
        self.failed.clear();
        self.committed.clear();
        self.used = false;
        let limit = self.sign_limit;
        let steps = async {
            let commits = if self.group.suite.has_frost() {
                self.sign_round1(session, key, candidates).await?
            } else {
                vec![]
            };
            let quorum: Vec<_> = if commits.is_empty() {
                candidates.iter().copied().take(usize::from(self.group.t)).collect()
            } else {
                commits.iter().map(|commit| commit.id).collect()
            };
            before_round2(&quorum)?;
            self.used = true;
            self.sign_round2(session, key, digest, tokens, candidates, commits).await
        };
        let result = timeout(limit, steps).await.unwrap_or_else(|_| {
            self.failed.extend(&self.busy);
            Err(ErrorCode::SessionTimeout.into())
        });
        if result.is_err() {
            self.sign_abort(session).await;
        }
        result.map_err(|error| ApiError { token_consumed: self.used, ..error.session(session) })
    }

    /// The participants that failed in the last signing session while another one answered correctly. A caller
    /// that asks them last in later sessions needs only `t` honest signer nodes. REQ-SIGN-047
    #[must_use]
    pub const fn failed(&self) -> &BTreeSet<u16> {
        &self.failed
    }

    /// Remembers the participant that an error names.
    fn name(&mut self, error: ApiError) -> ApiError {
        self.failed.extend(error.offending_participant);
        error
    }

    /// Collects `t` commit pairs. If a signer node fails, the next candidate replaces it. REQ-SIGN-048
    /// Lets every signer node delete its nonce pair of a failed session, because only a limited number can be open.
    /// A node that does not answer deletes it at the end of the session time. REQ-SIGN-050
    async fn sign_abort(&mut self, session: &SessionId) {
        let request = SignAbortRequest {
            session_id: HexArray(*session),
            key_id: self.group.key_id.clone(),
            suite_id: self.group.suite.id().to_owned(),
        };
        let calls = std::mem::take(&mut self.committed)
            .into_iter()
            .map(|id| (id, "/internal/sign/abort".to_owned(), Some(request.clone())));
        drop(timeout(ABORT_LIMIT, self.call::<SignAbortResponse, _>(calls.collect())).await);
    }

    async fn sign_round1(
        &mut self,
        session: &SessionId,
        key: &SigningKey<'_>,
        candidates: &[u16],
    ) -> Result<Vec<CommitPair>, ApiError> {
        let request = SignRound1Request {
            session_id: HexArray(*session),
            key_id: self.group.key_id.clone(),
            suite_id: self.group.suite.id().to_owned(),
            generation: HexArray(key.generation),
        };
        let mut commits = BTreeMap::new();
        let mut failure = Failure::default();
        let mut failed = Vec::new();
        let mut open = candidates.iter().copied();
        loop {
            let missing = usize::from(self.group.t) - commits.len();
            let next: Vec<_> = open.by_ref().take(missing).collect();
            if next.is_empty() {
                break;
            }
            let calls =
                next.iter().map(|id| (*id, "/internal/sign/round1".to_owned(), Some(request.clone())));
            for (id, answer) in self.call::<CommitWire, _>(calls.collect()).await {
                if answer.is_ok() {
                    self.committed.insert(id);
                }
                let commit = answer.map(CommitPair::from).and_then(|commit| {
                    let valid = commit.id == id && frost::check_commit(&commit).is_ok();
                    if valid { Ok(commit) } else { Err(CallError::Unreachable) }
                });
                match commit {
                    Ok(commit) => drop(commits.insert(id, commit)),
                    Err(error) => {
                        failure.add(error);
                        failed.push(id);
                    }
                }
            }
        }
        if !commits.is_empty() {
            self.failed.extend(failed);
        }
        if commits.len() < usize::from(self.group.t) {
            return Err(failure.into_error());
        }
        Ok(commits.into_values().collect())
    }

    async fn sign_round2(
        &mut self,
        session: &SessionId,
        key: &SigningKey<'_>,
        digest: &[u8],
        tokens: &[String],
        candidates: &[u16],
        commits: Vec<CommitPair>,
    ) -> Result<SignatureRecord, ApiError> {
        let suite = self.group.suite;
        let request = SignRound2Request {
            session_id: HexArray(*session),
            key_id: self.group.key_id.clone(),
            suite_id: suite.id().to_owned(),
            generation: HexArray(key.generation),
            commits: commits.iter().copied().map(Into::into).collect(),
            message_digest: Hex(digest.to_vec()),
            approval_tokens: tokens.to_vec(),
        };
        let payload = signing_payload(suite, &self.group.key_id, digest, session);
        let mut answers = Answers::default();
        let mut failure = Failure::default();
        let mut failed = Vec::new();
        let mut unused = true;
        // A FROST quorum is fixed by its commit list. For the PQ-only suite the next candidate can help.
        let mut open: Box<dyn Iterator<Item = u16> + Send + '_> = if suite.has_frost() {
            Box::new(commits.iter().map(|commit| commit.id))
        } else {
            Box::new(candidates.iter().copied())
        };
        loop {
            let missing = usize::from(self.group.t) - answers.ids.len();
            let next: Vec<_> = open.by_ref().take(missing).collect();
            if next.is_empty() {
                break;
            }
            let calls =
                next.iter().map(|id| (*id, "/internal/sign/round2".to_owned(), Some(request.clone())));
            for (id, answer) in self.call::<SignRound2Response, _>(calls.collect()).await {
                match answer {
                    Ok(answer) => {
                        answers
                            .add(suite, key.public, &payload, id, answer)
                            .map_err(|error| self.name(error))?;
                    }
                    Err(error) => {
                        unused &= refused_tokens(&error);
                        failure.add(error);
                        failed.push(id);
                    }
                }
            }
        }
        // If no participant accepts the request, then the request is the likely reason.
        if !answers.ids.is_empty() {
            self.failed.extend(failed);
        }
        if answers.ids.len() < usize::from(self.group.t) {
            self.used = !unused || !answers.ids.is_empty();
            return Err(failure.into_error());
        }
        let ed25519 = match &key.public.frost {
            Some(public) => {
                let signature = frost::aggregate(public, &commits, &answers.shares, &payload);
                Some(signature.map_err(|error| self.name(cheater(error)))?)
            }
            None => None,
        };
        let signature =
            group::encode_signature(suite, self.group.t, session, ed25519.as_ref(), &answers.signatures);
        // REQ-SIGN-025: the released bytes are the verified bytes.
        group::verify_signature(suite, &key.public.group_key(), &self.group.key_id, digest, &signature)
            .map_err(|_| ErrorCode::Cheater)?;
        Ok(SignatureRecord {
            session_id: HexArray(*session),
            suite_id: suite.id().to_owned(),
            key_epoch: key.epoch,
            generation: HexArray(key.generation),
            signature_payload: Hex(signature),
            participant_ids: answers.ids,
        })
    }
}

/// A generation that can sign now, and the participants that hold it.
pub struct Selection {
    pub public: GroupPublic,
    pub generation: Hash,
    pub epoch: u64,
    pub holders: Vec<u16>,
}

/// The generation that a session signs with.
pub struct SigningKey<'a> {
    pub public: &'a GroupPublic,
    pub generation: Hash,
    pub epoch: u64,
}

/// Tells if a signer node refused a request because of its tokens. It checks them before it uses one. If every node
/// of the session says so, at least one honest node did not sign, and no signature can exist. REQ-AUTH-035
const fn refused_tokens(error: &CallError) -> bool {
    use ErrorCode::{ApprovalsInsufficient, RateLimit, TokenClassical, TokenInvalid};
    let CallError::Api(error) = error else { return false };
    matches!(error.code, TokenInvalid | TokenClassical | ApprovalsInsufficient | RateLimit)
}

/// Names the participants that sent an invalid signature or signature share.
fn cheater(error: CryptoError) -> ApiError {
    match error {
        CryptoError::Cheaters(list) => ApiError::new(ErrorCode::Cheater).offender(list.first().copied()),
        _ => ErrorCode::Internal.into(),
    }
}

#[derive(Default)]
struct Answers {
    ids: Vec<u16>,
    shares: BTreeMap<u16, [u8; 32]>,
    signatures: BTreeMap<u16, Vec<u8>>,
}

impl Answers {
    fn add(
        &mut self,
        suite: Suite,
        public: &GroupPublic,
        payload: &[u8],
        id: u16,
        answer: SignRound2Response,
    ) -> Result<(), ApiError> {
        let invalid = || cheater(CryptoError::Cheaters(vec![id]));
        if answer.participant_id != id
            || answer.signature_share.is_some() != suite.has_frost()
            || answer.pq_signature.is_some() != suite.has_pq()
        {
            return Err(invalid());
        }
        if let Some(signature) = answer.pq_signature {
            let key = public.pq.get(&id).ok_or(ErrorCode::Internal)?;
            pq::verify(key, payload, &signature.0).map_err(|_| invalid())?;
            self.signatures.insert(id, signature.0);
        }
        if let Some(share) = answer.signature_share {
            self.shares.insert(id, share.0);
        }
        self.ids.push(id);
        self.ids.sort_unstable();
        Ok(())
    }
}

/// The first reason why too few signer nodes answered.
#[derive(Default)]
struct Failure(Option<ApiError>);

impl Failure {
    fn add(&mut self, error: CallError) {
        if let CallError::Api(error) = error {
            self.0.get_or_insert(error);
        }
    }

    /// A statement of a signer node explains more than a missing answer.
    fn into_error(self) -> ApiError {
        self.0.unwrap_or_else(|| ErrorCode::SignersUnavailable.into())
    }
}

/// Verifies a signed key status against the roster and the nonce of the caller.
pub fn check_status(
    group: &Group,
    id: u16,
    nonce: &[u8; 32],
    wire: &EnvelopeWire,
) -> Result<StatusBody, CryptoError> {
    let envelope = Envelope::try_from(wire)?;
    group.check(Kind::Status, &envelope)?;
    let body = StatusBody::decode(&envelope.body)?;
    if envelope.header.sender != id || body.nonce != *nonce || envelope.header.base != NO_BASE {
        return Err(CryptoError::Protocol("the status does not answer this request"));
    }
    Ok(body)
}
