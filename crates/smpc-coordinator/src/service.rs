//! The public API: permissions, sessions, and their results.

use crate::{
    config::{Client, Config, Operation, Signer},
    db::{AuditCheck, Db, KeyRow, Trace},
    monitor::Monitor,
};
use hyper::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use smpc_crypto::{
    Hash, SessionId, Suite,
    encoding::{to_hex, valid_key_id},
    random_bytes,
    token::{Approval, Claims, MAX_TOKENS, Request as TokenRequest},
};
use smpc_proto::{
    ApiError, ErrorCode, GIT_COMMIT, Hex, MAX_DIGEST_LEN, VERSION,
    driver::{Fleet, SigningKey},
    log,
    proof::Group,
    server::{READ_LIMIT, Request},
    wire::{self, EnvelopeWire, KeyRecord, SignatureRecord},
};
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, RwLock, Semaphore},
    task::{block_in_place, spawn_blocking},
    time::{sleep, timeout},
};

/// Longer than every session limit, so an accepted session can finish during a stop. REQ-OPS-016
pub const STOP_LIMIT: Duration = Duration::from_secs(65);
const REPAIR_INTERVAL: Duration = Duration::from_secs(5);
const EXPIRY_INTERVAL: Duration = Duration::from_secs(60);
/// How many requests of one client can read the database at the same time, and how many of them can ask the signer
/// nodes for their status. Without these limits one client could take all threads, or all connections. REQ-SEC-035
const MAX_REQUESTS: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InitRequest {
    key_id: String,
    suite_id: String,
    t: u16,
    n: u16,
    signer_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignRequest {
    suite_id: String,
    message_digest: Hex,
    approval_tokens: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiteRequest {
    suite_id: String,
}

#[derive(Serialize)]
struct RefreshResponse {
    #[serde(flatten)]
    record: KeyRecord,
    backups_missing: Vec<String>,
}

#[derive(Serialize)]
struct ReadResponse {
    #[serde(flatten)]
    record: KeyRecord,
    signer_status: Vec<EnvelopeWire>,
}

/// The locks of one key group.
#[derive(Default)]
struct KeyLock {
    /// Held by a create, refresh, purge, or repair.
    change: Arc<tokio::sync::Mutex<()>>,
    /// Shared by signing sessions, and exclusive for a refresh or a purge. REQ-REFR-009
    signing: Arc<RwLock<()>>,
}

/// What one client can use at the same time, so that no client can take the share of another one.
struct Places {
    /// REQ-SIGN-046
    sessions: Arc<Semaphore>,
    /// Requests that read the database before their answer or before their session. REQ-SEC-035
    requests: Arc<Semaphore>,
    /// Requests for the signed status of the signer nodes. REQ-SEC-035
    statuses: Arc<Semaphore>,
    /// Checks of the audit chain. REQ-AUD-012
    checks: Arc<Semaphore>,
}

/// A request that has its place among the requests of its client. A session takes a place of its own.
struct Turn<'a> {
    client: &'a str,
    place: OwnedSemaphorePermit,
}

pub struct Service {
    db: Db,
    signers: BTreeMap<String, Signer>,
    clients: HashMap<String, Client>,
    monitor: Monitor,
    storage_ok: AtomicBool,
    locks: Mutex<HashMap<String, Arc<KeyLock>>>,
    places: HashMap<String, Places>,
    /// Lets the audit checks of different clients run one after the other, in the order of their arrival.
    checks: Arc<Semaphore>,
    max_sessions: u32,
    max_token_lifetime: u64,
    key_limit: Duration,
}

/// Builds the key group of a request or of a stored row from the configured signer nodes.
pub fn group(
    signers: &BTreeMap<String, Signer>,
    key_id: &str,
    suite: Suite,
    t: u16,
    names: &[String],
) -> Result<Group, String> {
    let mut members = Vec::new();
    for name in names {
        let signer = signers.get(name).ok_or_else(|| format!("{name}: no such signer node"))?;
        members.push((name.clone(), signer.identity.clone()));
    }
    Group::new(key_id, suite, t, members).map_err(|error| error.to_string())
}

/// Connects a session to the signer nodes of a group.
pub fn fleet(signers: &BTreeMap<String, Signer>, group: Arc<Group>) -> Fleet {
    let endpoints: Vec<_> = group
        .members()
        .iter()
        .filter_map(|member| signers.get(&member.name).map(|signer| signer.endpoint.clone()))
        .collect();
    Fleet::new(group, endpoints)
}

fn new_session() -> Result<SessionId, ApiError> {
    random_bytes().map_err(|_| ErrorCode::Internal.into())
}

/// The fields of an audit record that are known when a session starts. REQ-AUD-002
fn audit_fields(
    kind: &str,
    session: Option<&SessionId>,
    group: &Group,
    epoch: Option<u64>,
    ids: &[u16],
) -> Value {
    json!({
        "session_id": session.map(|session| to_hex(session)),
        "session_type": kind,
        "key_id": group.key_id,
        "suite_id": group.suite.id(),
        "key_epoch": epoch,
        "participant_ids": ids,
        "message_digest": null,
        "approvals": null,
    })
}

fn set(fields: &mut Value, name: &str, value: impl Into<Value>) {
    if let Value::Object(map) = fields {
        map.insert(name.into(), value.into());
    }
}

/// Waits for a place as long as the server waits for a request.
async fn place(places: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, ApiError> {
    let place = timeout(READ_LIMIT, Arc::clone(places).acquire_owned()).await;
    place.map_err(|_| ErrorCode::SessionLimit)?.map_err(|_| ErrorCode::Internal.into())
}

/// Reads the claims of each token. Only a signer node can verify them. A forged token must not stay in the
/// database for longer than a real one could. REQ-AUTH-032, 036, 037
fn read_tokens(
    request: &SignRequest,
    key_id: &str,
    suite: Suite,
    max_lifetime: u64,
) -> Result<Vec<Approval>, ApiError> {
    let now = log::now();
    let mut approvals: Vec<Approval> = Vec::new();
    for token in &request.approval_tokens {
        let covered = TokenRequest { key_id, suite, digest: &request.message_digest.0 };
        let claims = Claims::parse(token).map_err(|_| ErrorCode::TokenInvalid)?;
        claims.check(covered, now).map_err(|_| ErrorCode::TokenInvalid)?;
        claims.check_times(now, max_lifetime).map_err(|_| ErrorCode::TokenInvalid)?;
        let approval = claims.approval();
        if approvals.iter().any(|known| (&known.iss, &known.jti) == (&approval.iss, &approval.jti)) {
            return Err(ErrorCode::TokenReplayed.into());
        }
        approvals.push(approval);
    }
    Ok(approvals)
}

impl Service {
    pub fn new(
        db: Db,
        signers: BTreeMap<String, Signer>,
        clients: HashMap<String, Client>,
        config: &Config,
    ) -> Result<Arc<Self>, String> {
        let text = |error: ApiError| error.to_string();
        for row in db.keys().map_err(text)? {
            let suite = wire::suite(&row.suite_id).map_err(text)?;
            let known = group(&signers, &row.key_id, suite, row.t, &row.signers)?;
            if *known.policy_hash() != row.policy_hash {
                return Err(format!("{}: a signer bundle differs from the one at the creation", row.key_id));
            }
        }
        db.recover().map_err(text)?;
        let places = |count| Arc::new(Semaphore::new(count));
        let own = || Places {
            sessions: places(config.max_sessions as usize),
            requests: places(MAX_REQUESTS),
            statuses: places(MAX_REQUESTS),
            checks: places(1),
        };
        let clients_places = clients.keys().map(|name| (name.clone(), own())).collect();
        Ok(Arc::new(Self {
            db,
            monitor: Monitor::start(&signers),
            storage_ok: AtomicBool::new(true),
            signers,
            clients,
            locks: Mutex::default(),
            places: clients_places,
            checks: places(1),
            max_sessions: config.max_sessions,
            max_token_lifetime: config.max_token_lifetime_seconds,
            key_limit: Duration::from_secs(config.key_session_seconds),
        }))
    }

    /// Runs a database step without a stop of the other tasks.
    fn db<T>(&self, step: impl FnOnce(&Db) -> T) -> T {
        block_in_place(|| step(&self.db))
    }

    fn lock(&self, key_id: &str) -> Arc<KeyLock> {
        let mut locks = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lock) = locks.get(key_id) {
            return Arc::clone(lock);
        }
        // Nobody can take a lock of the map now, so one without another owner is free. Without this step the names of
        // failed creations would stay in memory.
        locks.retain(|_, lock| {
            let owners = [Arc::strong_count(lock), Arc::strong_count(&lock.signing)];
            owners.iter().any(|count| *count > 1)
        });
        Arc::clone(locks.entry(key_id.to_owned()).or_default())
    }

    fn places(&self, client: &str) -> Result<&Places, ApiError> {
        self.places.get(client).ok_or_else(|| ErrorCode::ClientForbidden.into())
    }

    /// Waits until fewer requests of this client read the database. REQ-SEC-035
    async fn turn<'a>(&self, client: &'a str) -> Result<Turn<'a>, ApiError> {
        Ok(Turn { client, place: place(&self.places(client)?.requests).await? })
    }

    /// Runs a session in its own task, so it also ends if the client goes away. REQ-SIGN-045, 046
    async fn session<T: Send + 'static>(
        &self,
        turn: Turn<'_>,
        work: impl Future<Output = Result<T, ApiError>> + Send + 'static,
    ) -> Result<T, ApiError> {
        let sessions = Arc::clone(&self.places(turn.client)?.sessions);
        let slot = sessions.try_acquire_owned().map_err(|_| ErrorCode::SessionLimit)?;
        drop(turn.place);
        let task = tokio::spawn(async move {
            let result = work.await;
            drop(slot);
            result
        });
        task.await.map_err(|_| ErrorCode::Internal)?
    }

    /// Waits until the sessions whose clients went away have their results too.
    pub async fn drain(&self) {
        let ended = async {
            for places in self.places.values() {
                drop(places.sessions.acquire_many(self.max_sessions).await);
            }
        };
        if timeout(STOP_LIMIT, ended).await.is_err() {
            log::message("stopped", "some sessions did not end in time");
        }
    }

    /// Answers one request of a pinned client.
    pub async fn route(self: Arc<Self>, request: Request) -> Result<Vec<u8>, ApiError> {
        let result = self.dispatch(&request).await;
        if let Err(error) = &result {
            let line = format!("{} {} {}: {error}", request.peer, request.method, request.path);
            log::message("request_failed", &line);
        }
        result
    }

    fn permit(&self, request: &Request, operation: Operation, key_id: Option<&str>) -> Result<(), ApiError> {
        let client = self.clients.get(&request.peer).ok_or(ErrorCode::ClientForbidden)?;
        if !client.allows(operation, key_id) {
            return Err(ErrorCode::ClientForbidden.into());
        }
        if key_id.is_some_and(|key_id| !valid_key_id(key_id)) {
            return Err(ErrorCode::InvalidParams.into());
        }
        Ok(())
    }

    async fn dispatch(self: &Arc<Self>, request: &Request) -> Result<Vec<u8>, ApiError> {
        let path: Vec<_> = request.path.strip_prefix("/v1/").unwrap_or_default().split('/').collect();
        let query = request.query.as_deref();
        // The HTTP server sends the answer of a HEAD request without its body.
        let read_only = matches!(request.method, Method::GET | Method::HEAD);
        if !read_only && (request.method != Method::POST || query.is_some()) {
            return Err(ErrorCode::InvalidParams.into());
        }
        match (read_only, path.as_slice()) {
            (false, ["keys", "init"]) => {
                self.permit(request, Operation::Init, None)?;
                let body: InitRequest = wire::parse(&request.body)?;
                self.permit(request, Operation::Init, Some(&body.key_id))?;
                wire::encode(&self.init(self.turn(&request.peer).await?, body).await?)
            }
            (false, ["keys", key_id, "sign"]) => {
                self.permit(request, Operation::Sign, Some(key_id))?;
                let body = wire::parse(&request.body)?;
                wire::encode(&self.sign(self.turn(&request.peer).await?, key_id, body).await?)
            }
            (false, ["keys", key_id, "refresh"]) => {
                self.permit(request, Operation::Refresh, Some(key_id))?;
                let body = wire::parse(&request.body)?;
                wire::encode(&self.refresh(self.turn(&request.peer).await?, key_id, &body).await?)
            }
            (false, ["keys", key_id, "purge"]) => {
                self.permit(request, Operation::Refresh, Some(key_id))?;
                let body = wire::parse(&request.body)?;
                let generation = self.purge(self.turn(&request.peer).await?, key_id, &body).await?;
                wire::encode(&json!({"key_id": key_id, "generation": to_hex(&generation)}))
            }
            (true, ["keys", key_id]) => {
                self.permit(request, Operation::Read, Some(key_id))?;
                let nonce = wire::nonce(query)?;
                self.read(self.turn(&request.peer).await?, key_id, nonce).await
            }
            (true, ["keys", key_id, "signatures"]) => {
                self.permit(request, Operation::Read, Some(key_id))?;
                let values = wire::parameters(query, &["iss", "jti"])?;
                let [Some(iss), Some(jti)] = values.as_slice() else {
                    return Err(ErrorCode::InvalidParams.into());
                };
                let _turn = self.turn(&request.peer).await?;
                let found = self.db(|db| db.signature(key_id, iss, jti))?;
                Ok(found.ok_or(ErrorCode::SignatureNotFound)?.into_bytes())
            }
            (true, ["audit", "verify"]) if query.is_none() => {
                self.permit(request, Operation::Audit, None)?;
                let check = self.check_audit(&request.peer).await?;
                wire::encode(&json!({
                    "record_count": check.head.count,
                    "head_sha512": to_hex(&check.head.hash),
                    "chain_valid": check.valid,
                }))
            }
            (true, ["health"]) if query.is_none() => wire::encode(&json!({
                "version": VERSION,
                "git_commit": GIT_COMMIT,
                "storage_ok": self.storage_ok.load(Ordering::Relaxed),
                "signers_reachable": self.monitor.count(),
            })),
            _ => Err(ErrorCode::InvalidParams.into()),
        }
    }

    /// Checks the audit chain in a thread of its own. The work grows with the number of records, so one check runs
    /// at a time, and each client has at most one that runs or waits for the others. REQ-AUD-012
    async fn check_audit(self: &Arc<Self>, client: &str) -> Result<AuditCheck, ApiError> {
        let own = place(&self.places(client)?.checks).await?;
        let next = Arc::clone(&self.checks).acquire_owned().await.map_err(|_| ErrorCode::Internal)?;
        let service = Arc::clone(self);
        // The check goes on if its client leaves, and it keeps both places until its end.
        let check = spawn_blocking(move || {
            let _places = (own, next);
            service.db.check_audit()
        });
        check.await.map_err(|_| ErrorCode::Internal)?.map_err(|error| {
            log::message("storage_error", &error);
            ErrorCode::StorageSync.into()
        })
    }

    /// Loads a complete key group. The suite of the request must be the suite of the group.
    fn key(&self, key_id: &str, suite_id: Option<&str>) -> Result<(KeyRow, KeyRecord, Arc<Group>), ApiError> {
        let suite = suite_id.map(wire::suite).transpose()?;
        let mut row = self.db(|db| db.key(key_id))?.ok_or(ErrorCode::KeyNotFound)?;
        let record = row.record.take().ok_or(ErrorCode::KeyNotActive)?;
        let stored = wire::suite(&row.suite_id)?;
        if suite.is_some_and(|suite| suite != stored) {
            return Err(ErrorCode::InvalidParams.into());
        }
        let group = self.group_of(&row)?;
        Ok((row, record, group))
    }

    fn group_of(&self, row: &KeyRow) -> Result<Arc<Group>, ApiError> {
        let suite = wire::suite(&row.suite_id)?;
        group(&self.signers, &row.key_id, suite, row.t, &row.signers).map(Arc::new).map_err(|error| {
            log::message("configuration_error", &error);
            ErrorCode::Internal.into()
        })
    }

    /// Writes the audit record of a session and logs its end.
    fn finish(
        &self,
        session: &SessionId,
        fields: Value,
        error: Option<&ApiError>,
        trace: &Trace<'_>,
    ) -> Result<(), ApiError> {
        let key_id = fields.get("key_id").and_then(Value::as_str).map(str::to_owned);
        self.db(|db| db.finish(session, fields, error, trace))?;
        let name = match error {
            None => "session_completed",
            Some(error) if error.offending_participant.is_some() => "CHEATER_DETECTED",
            Some(error) if !error.disputed_participants.is_empty() => "DISPUTED",
            Some(_) => "session_failed",
        };
        log::event(name, key_id.as_deref(), Some(session), error);
        Ok(())
    }

    async fn init(self: &Arc<Self>, turn: Turn<'_>, request: InitRequest) -> Result<KeyRecord, ApiError> {
        let suite = wire::suite(&request.suite_id)?;
        if request.signer_ids.len() != usize::from(request.n) {
            return Err(ErrorCode::InvalidParams.into());
        }
        // This also checks `t`, `n`, and that no signer node occurs twice. REQ-ARCH-005 to 010
        let group = group(&self.signers, &request.key_id, suite, request.t, &request.signer_ids)
            .map_err(|_| ErrorCode::InvalidParams)?;
        let service = Arc::clone(self);
        self.session(turn, async move { service.create(Arc::new(group), request.signer_ids).await }).await
    }

    async fn create(&self, group: Arc<Group>, signers: Vec<String>) -> Result<KeyRecord, ApiError> {
        let key_id = group.key_id.as_str();
        let lock = self.lock(key_id);
        let _change = lock.change.try_lock().map_err(|_| ErrorCode::KeyExists)?;
        let row = KeyRow {
            key_id: key_id.to_owned(),
            suite_id: group.suite.id().to_owned(),
            t: group.t,
            signers,
            policy_hash: *group.policy_hash(),
            record: None,
            pending: false,
        };
        let session = new_session()?;
        let ids: Vec<_> = (1..=group.n).collect();
        let mut fields = audit_fields("init", Some(&session), &group, None, &ids);
        self.db(|db| db.start_create(&row, &session, &fields))?;
        let mut fleet = fleet(&self.signers, Arc::clone(&group)).key_limit(self.key_limit);
        let result = fleet.create(&session, &self.db).await;
        match &result {
            Ok(record) => {
                set(&mut fields, "key_epoch", record.key_epoch);
                self.db(|db| db.set_record(record))?;
            }
            Err(_) => self.db(|db| db.remove_unused_key(key_id))?,
        }
        self.finish(&session, fields, result.as_ref().err(), &Trace::Nothing)?;
        result
    }

    async fn sign(
        self: &Arc<Self>,
        turn: Turn<'_>,
        key_id: &str,
        request: SignRequest,
    ) -> Result<SignatureRecord, ApiError> {
        let (row, _, group) = self.key(key_id, Some(&request.suite_id))?;
        let digest_len = request.message_digest.0.len();
        if !(1..=MAX_DIGEST_LEN).contains(&digest_len) || request.approval_tokens.len() > MAX_TOKENS {
            return Err(ErrorCode::InvalidParams.into());
        }
        if request.approval_tokens.is_empty() {
            return Err(ErrorCode::ApprovalsInsufficient.into());
        }
        let approvals = read_tokens(&request, key_id, group.suite, self.max_token_lifetime)?;
        if self.db(|db| db.is_consumed(key_id, &approvals))? {
            return Err(ErrorCode::TokenReplayed.into());
        }
        let signing = Arc::clone(&self.lock(key_id).signing);
        let guard = signing.try_read_owned().map_err(|_| ErrorCode::RefreshActive)?;
        let candidates = self.monitor.candidates(key_id, &row.signers);
        let service = Arc::clone(self);
        self.session(turn, async move {
            let _guard = guard;
            // A refresh can have ended after the first look, and none can start now.
            let (_, record, _) = service.key(&group.key_id, None)?;
            service.run_sign(&group, &record, &request, &approvals, &candidates).await
        })
        .await
    }

    async fn run_sign(
        &self,
        group: &Arc<Group>,
        record: &KeyRecord,
        request: &SignRequest,
        approvals: &[Approval],
        candidates: &[u16],
    ) -> Result<SignatureRecord, ApiError> {
        let session = new_session()?;
        let public =
            wire::public_data(group.suite, (group.t, group.n), &record.group_key, &record.verifying_shares)
                .map_err(|_| ErrorCode::Internal)?;
        let key = SigningKey { public: &public, generation: record.generation.0, epoch: record.key_epoch };
        let mut fields = audit_fields("sign", Some(&session), group, Some(record.key_epoch), &[]);
        set(&mut fields, "message_digest", to_hex(&request.message_digest.0));
        let list = approvals.iter().map(|approval| json!({"iss": approval.iss, "jti": approval.jti}));
        set(&mut fields, "approvals", list.collect::<Vec<_>>());
        // The closure needs its own reference, and the audit record needs the quorum after a failure too.
        let quorum = Mutex::new(Vec::new());
        let consume = |ids: &[u16]| {
            let mut fields = fields.clone();
            set(&mut fields, "participant_ids", ids);
            self.db(|db| db.consume(&group.key_id, approvals, &session, &fields))?;
            ids.clone_into(&mut quorum.lock().unwrap_or_else(PoisonError::into_inner));
            Ok(())
        };
        let (digest, tokens) = (&request.message_digest.0, &request.approval_tokens);
        let mut fleet = fleet(&self.signers, Arc::clone(group));
        let result = fleet.sign(&session, &key, digest, tokens, candidates, consume).await;
        for member in fleet.failed().iter().filter_map(|id| group.member(*id)) {
            self.monitor.failed(&group.key_id, &member.name);
            let text = format!("{} in session {} of {}", member.name, to_hex(&session), group.key_id);
            log::message("signer_failed", &text);
        }
        let quorum = quorum.into_inner().unwrap_or_else(PoisonError::into_inner);
        // The tokens stay in the database if the last step fails.
        let token_consumed = !quorum.is_empty();
        let ids = result.as_ref().map_or(quorum, |signed| signed.participant_ids.clone());
        set(&mut fields, "participant_ids", ids);
        let expires = approvals.iter().map(|approval| approval.exp).max().unwrap_or_default();
        let trace = match &result {
            Ok(signed) => Trace::Signature(signed, expires),
            Err(error) if token_consumed && !error.token_consumed => Trace::Unused(&group.key_id, approvals),
            Err(_) => Trace::Nothing,
        };
        self.finish(&session, fields, result.as_ref().err(), &trace)
            .map_err(|error| ApiError { token_consumed, ..error.session(&session) })?;
        result
    }

    async fn refresh(
        self: &Arc<Self>,
        turn: Turn<'_>,
        key_id: &str,
        request: &SuiteRequest,
    ) -> Result<RefreshResponse, ApiError> {
        let (_, _, group) = self.key(key_id, Some(&request.suite_id))?;
        if group.suite == Suite::PqQuorum {
            return Err(ErrorCode::RefreshUnsupported.into());
        }
        let service = Arc::clone(self);
        self.session(turn, async move { service.run_refresh(&group).await }).await
    }

    async fn run_refresh(&self, group: &Arc<Group>) -> Result<RefreshResponse, ApiError> {
        let lock = self.lock(&group.key_id);
        let _change = lock.change.try_lock().map_err(|_| ErrorCode::RefreshActive)?;
        let _signing = lock.signing.write().await;
        let epoch = self.key(&group.key_id, None)?.1.key_epoch;
        let session = new_session()?;
        let ids: Vec<_> = (1..=group.n).collect();
        let mut fields = audit_fields("refresh", Some(&session), group, Some(epoch), &ids);
        self.db(|db| db.start(&session, &fields))?;
        let mut fleet = fleet(&self.signers, Arc::clone(group)).key_limit(self.key_limit);
        // Before this refresh starts, an interrupted one ends. The audit record then needs the new epoch.
        self.complete(&mut fleet, &mut fields).await?;
        let result = fleet.refresh(&session, &self.db).await;
        if let Ok(record) = &result {
            set(&mut fields, "key_epoch", record.key_epoch);
            self.db(|db| db.set_record(record))?;
        }
        self.finish(&session, fields, result.as_ref().err(), &Trace::Nothing)?;
        let record = result?;
        let statuses = fleet.statuses(&new_session()?).await;
        let backups_missing = fleet.backups_missing(&statuses, &record.generation.0);
        Ok(RefreshResponse { record, backups_missing })
    }

    /// Completes an interrupted creation or refresh of this key group if the signer nodes allow it.
    async fn complete(&self, fleet: &mut Fleet, fields: &mut Value) -> Result<(), ApiError> {
        let key_id = fields.get("key_id").and_then(Value::as_str).unwrap_or_default();
        if self.db(|db| db.key(key_id))?.is_some_and(|row| row.pending)
            && let Ok(record) = fleet.import(&self.db).await
        {
            self.db(|db| db.set_record(&record))?;
            set(fields, "key_epoch", record.key_epoch);
        }
        Ok(())
    }

    async fn purge(
        self: &Arc<Self>,
        turn: Turn<'_>,
        key_id: &str,
        request: &SuiteRequest,
    ) -> Result<Hash, ApiError> {
        let (_, _, group) = self.key(key_id, Some(&request.suite_id))?;
        let service = Arc::clone(self);
        self.session(turn, async move { service.run_purge(&group).await }).await
    }

    async fn run_purge(&self, group: &Arc<Group>) -> Result<Hash, ApiError> {
        let lock = self.lock(&group.key_id);
        let _change = lock.change.try_lock().map_err(|_| ErrorCode::RefreshActive)?;
        let _signing = lock.signing.write().await;
        let epoch = self.key(&group.key_id, None)?.1.key_epoch;
        // A purge has no session on the wire. This value only names the open entry until the audit record.
        let entry = new_session()?;
        let ids: Vec<_> = (1..=group.n).collect();
        let mut fields = audit_fields("purge", None, group, Some(epoch), &ids);
        self.db(|db| db.start(&entry, &fields))?;
        let mut fleet = fleet(&self.signers, Arc::clone(group));
        let result = fleet.purge(&self.db).await.and_then(|purged| {
            if purged.backups_missing.is_empty() {
                Ok(purged.generation)
            } else {
                log::message("backup_required", &purged.backups_missing.join(", "));
                Err(ErrorCode::BackupRequired.into())
            }
        });
        // The step before a purge can complete an interrupted refresh.
        self.complete(&mut fleet, &mut fields).await?;
        self.finish(&entry, fields, result.as_ref().err(), &Trace::Nothing)?;
        result
    }

    async fn read(&self, turn: Turn<'_>, key_id: &str, nonce: Option<[u8; 32]>) -> Result<Vec<u8>, ApiError> {
        let (_, record, group) = self.key(key_id, None)?;
        let Some(nonce) = nonce else { return wire::encode(&record) };
        drop(turn.place);
        let place = place(&self.places(turn.client)?.statuses).await?;
        let mut fleet = fleet(&self.signers, group);
        // The signer nodes answer even if the client leaves, so the place stays taken until then.
        let task = tokio::spawn(async move {
            let _place = place;
            fleet.statuses(&nonce).await
        });
        let statuses = task.await.map_err(|_| ErrorCode::Internal)?;
        let signer_status = statuses.into_iter().map(|status| status.envelope).collect();
        wire::encode(&ReadResponse { record, signer_status })
    }

    /// Tests the storage regularly for the health answer. REQ-OPS-020
    pub async fn watch_storage(self: Arc<Self>) {
        loop {
            // A fault already wrote its log line.
            self.storage_ok.store(self.db(Db::test_write).is_ok(), Ordering::Relaxed);
            sleep(REPAIR_INTERVAL).await;
        }
    }

    /// Completes interrupted create and refresh sessions, and forgets expired tokens. REQ-REFR-015
    pub async fn maintain(self: Arc<Self>) {
        let mut waiting: HashMap<String, ErrorCode> = HashMap::new();
        let mut rounds = 0;
        loop {
            if rounds % (EXPIRY_INTERVAL.as_secs() / REPAIR_INTERVAL.as_secs()) == 0 {
                // An error already wrote its log line. The next round tries again.
                drop(self.db(|db| db.expire(log::now())));
            }
            rounds += 1;
            let rows = self.db(Db::keys).unwrap_or_default();
            for row in rows.into_iter().filter(|row| row.pending) {
                match self.repair(&row).await {
                    Ok(true) => {
                        waiting.remove(&row.key_id);
                        log::event("session_repaired", Some(&row.key_id), None, None);
                    }
                    Ok(false) => {}
                    Err(error) => {
                        if waiting.insert(row.key_id.clone(), error.code) != Some(error.code) {
                            log::event("repair_waits", Some(&row.key_id), None, Some(&error));
                        }
                    }
                }
            }
            sleep(REPAIR_INTERVAL).await;
        }
    }

    /// Returns false if another task changes this key group now.
    async fn repair(&self, row: &KeyRow) -> Result<bool, ApiError> {
        let lock = self.lock(&row.key_id);
        let Ok(_change) = lock.change.try_lock() else { return Ok(false) };
        let record = fleet(&self.signers, self.group_of(row)?).import(&self.db).await?;
        self.db(|db| db.set_record(&record))?;
        Ok(true)
    }
}
