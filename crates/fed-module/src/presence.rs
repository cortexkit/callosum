//! Pending phone and app presence requests and their federation operations.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_store::StoreError;
use fed_core::identity::PublicKey;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_protocol::session::{PresenceOutcome, PresenceReply, PresenceRequest};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::approval_public_key::{ApprovalKey, RSA_SIGNATURE_LEN};
use crate::config_consent::StoreDirectory;
use crate::consent_statement::{CurrentPhone, PhoneDirectory};
use crate::forwarder::DispatchOutcome;
use crate::lock_poison::lock_or_refuse;
use crate::presence_statement::{self, Answer, Binding, Check};
use crate::store::{pairing_id, AuditEvent, FedStore};
use crate::subscription::{ModuleWatch, ModuleWatchEnd, FED_TARGET_UNAVAILABLE};

pub(crate) const WATCH: &str = "callosum.presence_watch";
pub(crate) const ANSWER: &str = "callosum.presence_answer";
const MAX_PENDING: usize = 8;
const UNKNOWN: &str = "fed_presence_unknown";
const EXPIRED: &str = "fed_presence_expired";
const ALREADY_ANSWERED: &str = "fed_presence_already_answered";
const BAD_STATEMENT: &str = "fed_presence_bad_statement";

pub(crate) fn add_to_snapshot(snapshot: &mut Value, version: &str, supports_watches: bool) {
    let mut operations = vec![json!({"name": ANSWER, "kind": "query"})];
    if supports_watches {
        operations.push(json!({"name": WATCH, "kind": "query", "delivery": "watch"}));
    }
    crate::consent_key::add_management_operations(snapshot, version, operations);
}

fn unavailable(reason: &str) -> PresenceReply {
    PresenceReply::new(PresenceOutcome::Unavailable, Some(reason.into()))
}

/// Handle the daemon's presence request, including requests before startup completes.
pub async fn handle_daemon_request(
    registry: Option<&Arc<PresenceRegistry>>,
    request: PresenceRequest,
    cancel: CancellationToken,
) -> PresenceReply {
    match registry {
        Some(registry) => registry.request(request, cancel).await,
        None => unavailable("not_ready"),
    }
}

#[derive(Serialize)]
struct RequestNotice<'a> {
    request_id: &'a str,
    asked_by: &'a str,
    summary: &'a str,
    summary_sha256: &'a str,
    expires_at_ms: u64,
    computer: &'a str,
    device_fingerprint: &'a str,
    pairing_id: &'a str,
}

impl RequestNotice<'_> {
    fn binding(&self) -> Binding<'_> {
        Binding {
            computer: self.computer,
            device_fingerprint: self.device_fingerprint,
            expires_at_ms: self.expires_at_ms,
            pairing_id: self.pairing_id,
            request_id: self.request_id,
            summary_sha256: self.summary_sha256,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Answered(Answer),
    Expired,
    Withdrawn,
    KeyRemoved,
}

impl End {
    fn notice(self, request_id: &str) -> Vec<u8> {
        let ended = match self {
            Self::Answered(_) => "answered",
            Self::Expired => "expired",
            Self::Withdrawn | Self::KeyRemoved => "withdrawn",
        };
        json!({"request_id": request_id, "ended": ended})
            .to_string()
            .into_bytes()
    }

    fn reply(self) -> PresenceReply {
        let outcome = match self {
            Self::Answered(Answer::Approve) => PresenceOutcome::Verified,
            Self::Answered(Answer::Decline) => PresenceOutcome::Declined,
            Self::Expired => return unavailable("timed_out"),
            Self::Withdrawn => return unavailable("withdrawn"),
            Self::KeyRemoved => return unavailable("no_key"),
        };
        PresenceReply::new(outcome, None)
    }
}

struct Pending {
    request: Arc<PresenceRequest>,
    phone: CurrentPhone,
    device_fingerprint: String,
    summary_sha256: String,
    deadline: Instant,
    cancel: CancellationToken,
    finished: oneshot::Sender<End>,
}

impl Pending {
    fn notice<'a>(&'a self, computer: &'a str) -> RequestNotice<'a> {
        RequestNotice {
            request_id: &self.request.request_id,
            asked_by: &self.request.asked_by,
            summary: &self.request.summary,
            summary_sha256: &self.summary_sha256,
            expires_at_ms: self.request.expires_at_ms,
            computer,
            device_fingerprint: &self.device_fingerprint,
            pairing_id: &self.phone.pairing_id,
        }
    }

    fn due(&self) -> Option<End> {
        if self.cancel.is_cancelled() {
            Some(End::Withdrawn)
        } else if Instant::now() >= self.deadline
            || fed_core::time::now_ms() >= self.request.expires_at_ms
        {
            Some(End::Expired)
        } else {
            None
        }
    }
}

struct Ended {
    request_id: String,
    phone: CurrentPhone,
    end: End,
    forget_at: Instant,
    // Keep only the binding needed to reverify a signed retry, not the
    // original request text, answer, signature, or key.
    expires_at_ms: u64,
    summary_sha256: String,
}

impl Ended {
    fn answer_again(
        &self,
        computer: &str,
        key: Option<&ApprovalKey>,
        params: &Value,
    ) -> Result<(), Refusal> {
        let End::Answered(previous) = self.end else {
            return Err(Refusal::ended(self.end));
        };
        let binding = Binding {
            computer,
            device_fingerprint: &self.phone.peer.fingerprint(),
            expires_at_ms: self.expires_at_ms,
            pairing_id: &self.phone.pairing_id,
            request_id: &self.request_id,
            summary_sha256: &self.summary_sha256,
        };
        if check_answer(params, key, &binding)? == previous {
            Ok(())
        } else {
            Err(Refusal::AlreadyAnswered)
        }
    }
}

type Sender = mpsc::Sender<Vec<u8>>;

#[derive(Default)]
struct State {
    pending: HashMap<String, Pending>,
    // The daemon supplies unique random IDs. Keep recent terminal IDs for late
    // answers and retries without retaining them forever. After eviction, a
    // signed answer can only match a pending request with a future deadline.
    ended: VecDeque<Ended>,
    watches: Vec<(CurrentPhone, Sender)>,
}

impl State {
    fn prune_ended(&mut self) {
        let now = Instant::now();
        while self
            .ended
            .front()
            .is_some_and(|entry| entry.forget_at <= now)
        {
            self.ended.pop_front();
        }
    }

    fn send(&mut self, phone: &CurrentPhone, bytes: Vec<u8>) {
        // A watch that has stopped taking notices must reconnect for a fresh
        // list; it cannot hold up the other watches of the same device.
        self.watches.retain(|(owner, sender)| {
            !sender.is_closed() && (owner != phone || sender.try_send(bytes.clone()).is_ok())
        });
    }

    fn finish(&mut self, request_id: &str, end: End) {
        let Some(pending) = self.pending.remove(request_id) else {
            return;
        };
        self.send(&pending.phone, end.notice(request_id));
        self.prune_ended();
        if self.ended.len() == 1024 {
            self.ended.pop_front();
        }
        self.ended.push_back(Ended {
            request_id: request_id.to_owned(),
            phone: pending.phone,
            end,
            forget_at: Instant::now() + Duration::from_secs(300),
            expires_at_ms: pending.request.expires_at_ms,
            summary_sha256: pending.summary_sha256,
        });
        let _ = pending.finished.send(end);
    }
}

pub struct PresenceRegistry {
    store: Arc<FedStore>,
    directory: StoreDirectory,
    computer: String,
    release_proven: Box<dyn Fn(PublicKey) -> bool + Send + Sync>,
    // Keep key lookup and use ordered with removal so a request or answer
    // cannot use a key it read before the removal committed.
    key_gate: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<State>,
}

impl PresenceRegistry {
    pub(crate) fn new(
        store: Arc<FedStore>,
        computer: PublicKey,
        release_proven: impl Fn(PublicKey) -> bool + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            directory: StoreDirectory::new(Arc::clone(&store)),
            store,
            computer: computer.to_hex(),
            release_proven: Box::new(release_proven),
            key_gate: Arc::default(),
            state: Mutex::default(),
        })
    }

    /// Ask the device and return its first valid answer or the terminal reason.
    pub async fn request(
        self: &Arc<Self>,
        req: PresenceRequest,
        cancel: CancellationToken,
    ) -> PresenceReply {
        // Keep expiry, withdrawal and audit running if the caller stops awaiting us.
        let registry = Arc::clone(self);
        tokio::spawn(async move {
            let started = Instant::now();
            let req = Arc::new(req);
            let reply = registry.run_request(Arc::clone(&req), cancel).await;
            registry.audit(&req, &reply, started).await;
            reply
        })
        .await
        .expect("presence request task")
    }

    async fn run_request(
        self: &Arc<Self>,
        req: Arc<PresenceRequest>,
        cancel: CancellationToken,
    ) -> PresenceReply {
        if !is_id(&req.request_id)
            || !is_id(&req.device)
            || req.summary.is_empty()
            || req.summary.chars().count() > 200
        {
            return unavailable("bad_request");
        }
        let registry = Arc::clone(self);
        let device = req.device.to_ascii_lowercase();
        let device = crate::blocking::run_blocking("presence device lookup", move || {
            registry
                .directory
                .current_phone(&device)
                .filter(|phone| (registry.release_proven)(phone.peer))
                .or_else(|| registry.directory.current_app(&device))
        })
        .await
        .ok()
        .flatten();
        let Some(device) = device else {
            return unavailable("not_release_proven");
        };
        let key_guard = self.key_gate.lock().await;
        let registry = Arc::clone(self);
        let owner = device.clone();
        let has_key = crate::blocking::run_blocking("presence key lookup", move || {
            registry
                .directory
                .approval_key(owner.peer, &owner.pairing_id)
                .is_some()
        })
        .await
        .unwrap_or(false);
        if !has_key {
            return unavailable("no_key");
        }
        let remaining =
            Duration::from_millis(req.expires_at_ms.saturating_sub(fed_core::time::now_ms()));
        let Some(deadline) = Instant::now().checked_add(remaining) else {
            return unavailable("bad_request");
        };
        let (finished, mut end) = oneshot::channel();
        let pending = Pending {
            summary_sha256: format!(
                "sha256:{}",
                hex::encode(Sha256::digest(req.summary.as_bytes()))
            ),
            device_fingerprint: device.peer.fingerprint(),
            request: Arc::clone(&req),
            phone: device,
            deadline,
            cancel: cancel.clone(),
            finished,
        };
        if let Err(reason) = self.insert(pending) {
            return unavailable(reason);
        }
        drop(key_guard);
        let terminal = tokio::select! {
            outcome = &mut end => return outcome.map_or_else(|_| unavailable("internal"), End::reply),
            () = cancel.cancelled() => End::Withdrawn,
            () = tokio::time::sleep_until(deadline) => End::Expired,
        };
        {
            let Ok(mut state) = lock_or_refuse(&self.state) else {
                return unavailable("internal");
            };
            if state
                .pending
                .get(&req.request_id)
                .is_some_and(|pending| Arc::ptr_eq(&pending.request, &req))
            {
                state.finish(&req.request_id, terminal);
            }
        }
        end.await
            .map_or_else(|_| unavailable("internal"), End::reply)
    }

    fn insert(&self, pending: Pending) -> Result<(), &'static str> {
        let mut state = lock_or_refuse(&self.state).map_err(|_| "internal")?;
        state.prune_ended();
        let id = &pending.request.request_id;
        if state.pending.contains_key(id) || state.ended.iter().any(|entry| entry.request_id == *id)
        {
            return Err("bad_request");
        }
        state.watches.retain(|(_, sender)| !sender.is_closed());
        if !state
            .watches
            .iter()
            .any(|(phone, _)| *phone == pending.phone)
        {
            return Err("not_connected");
        }
        if state
            .pending
            .values()
            .filter(|entry| entry.phone.peer == pending.phone.peer)
            .count()
            >= MAX_PENDING
        {
            return Err("busy");
        }
        let bytes =
            serde_json::to_vec(&pending.notice(&self.computer)).expect("serialize presence notice");
        state.send(&pending.phone, bytes);
        state.pending.insert(id.clone(), pending);
        Ok(())
    }

    async fn audit(&self, req: &PresenceRequest, reply: &PresenceReply, started: Instant) {
        let store = Arc::clone(&self.store);
        let outcome = match reply.outcome {
            PresenceOutcome::Verified => "verified",
            PresenceOutcome::Declined => "declined",
            PresenceOutcome::Unavailable => "unavailable",
        };
        let event = AuditEvent {
            ts_unix_ms: fed_core::time::now_ms(),
            peer_fingerprint: if is_id(&req.device) {
                req.device.to_ascii_lowercase()
            } else {
                String::new()
            },
            incarnation: String::new(),
            seq: 0,
            module: "callosum".to_owned(),
            tool: "presence_request".to_owned(),
            decision: "allowed".to_owned(),
            outcome: Some(outcome.to_owned()),
            duration_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            detail: Some(json!({"asked_by": req.asked_by, "reason": reply.reason}).to_string()),
        };
        match crate::blocking::run_blocking("presence audit", move || store.append_audit(&event))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(target: "presence", "presence audit append failed: {error}")
            }
            Err(error) => tracing::warn!(target: "presence", "presence audit task failed: {error}"),
        }
    }

    async fn device_session(
        &self,
        peer: PublicKey,
        counter: Option<u64>,
    ) -> Option<(CurrentPhone, Option<ApprovalKey>)> {
        let counter = counter?;
        let store = Arc::clone(&self.store);
        let pairing = pairing_id(store.incarnation(), counter);
        let key = crate::blocking::run_blocking("presence pairing status", move || {
            store.consent_key_status(peer, counter)
        })
        .await
        .ok()?
        .ok()??;
        Some((
            CurrentPhone {
                peer,
                pairing_id: pairing,
            },
            key,
        ))
    }

    pub(crate) async fn remove_key(
        self: &Arc<Self>,
        peer: PublicKey,
        counter: u64,
    ) -> Result<Option<bool>, StoreError> {
        let key_guard = Arc::clone(&self.key_gate).lock_owned().await;
        let registry = Arc::clone(self);
        crate::blocking::run_blocking("consent key remove", move || {
            // The blocking task can outlive the caller. Keep the guard until
            // deletion and the in-memory withdrawal have both finished.
            let _key_guard = key_guard;
            let removed = registry.store.consent_key_remove(peer, counter)?;
            if removed == Some(true) {
                let pairing = pairing_id(registry.store.incarnation(), counter);
                let mut state = lock_or_refuse(&registry.state)
                    .map_err(|error| StoreError::Backend(error.to_string()))?;
                let pending: Vec<_> = state
                    .pending
                    .iter()
                    .filter(|(_, pending)| {
                        pending.phone.peer == peer && pending.phone.pairing_id == pairing
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in pending {
                    state.finish(&id, End::KeyRemoved);
                }
            }
            Ok(removed)
        })
        .await
        .map_err(|error| StoreError::Backend(error.to_string()))?
    }

    pub(crate) async fn watch(
        &self,
        peer: PublicKey,
        counter: Option<u64>,
    ) -> Result<Box<dyn ModuleWatch>, &'static str> {
        // Do not replay a pending notice between key deletion and withdrawal.
        let _key_guard = self.key_gate.lock().await;
        let (phone, _) = self
            .device_session(peer, counter)
            .await
            .ok_or("fed_not_exposed")?;
        let mut state = lock_or_refuse(&self.state).map_err(|_| FED_TARGET_UNAVAILABLE)?;
        let (sender, receiver) = mpsc::channel(crate::subscription::RELAY_QUEUE_NOTICES);
        for pending in state
            .pending
            .values()
            .filter(|entry| entry.phone == phone && entry.due().is_none())
        {
            let bytes = serde_json::to_vec(&pending.notice(&self.computer))
                .expect("serialize presence notice");
            sender
                .try_send(bytes)
                .expect("initial notices fit the watch queue");
        }
        state.watches.retain(|(_, sender)| !sender.is_closed());
        state.watches.push((phone, sender));
        Ok(Box::new(Watch(receiver)))
    }

    pub(crate) async fn serve_answer(
        self: &Arc<Self>,
        peer: PublicKey,
        counter: Option<u64>,
        body: &[u8],
    ) -> DispatchOutcome {
        let Ok(call) = serde_json::from_slice::<Value>(body) else {
            return Refusal::Statement(Check::Members).dispatch();
        };
        let params = &call["params"];
        let Some(id) = params["request_id"].as_str().filter(|id| is_id(id)) else {
            return Refusal::Unknown.dispatch();
        };
        let key_guard = Arc::clone(&self.key_gate).lock_owned().await;
        let Some((phone, key)) = self.device_session(peer, counter).await else {
            return Refusal::Unknown.dispatch();
        };
        let id = id.to_owned();
        let registry = Arc::clone(self);
        match crate::blocking::run_blocking("presence answer", move || {
            let _key_guard = key_guard;
            registry.answer(&phone, key.as_ref(), &id, &call["params"])
        })
        .await
        {
            Ok(Ok(())) => DispatchOutcome::Response {
                body: b"{}".to_vec(),
                binary: false,
            },
            Ok(Err(refusal)) => refusal.dispatch(),
            Err(error) => DispatchOutcome::Internal(error.to_string()),
        }
    }

    fn answer(
        &self,
        phone: &CurrentPhone,
        key: Option<&ApprovalKey>,
        id: &str,
        params: &Value,
    ) -> Result<(), Refusal> {
        let mut state = lock_or_refuse(&self.state).map_err(|_| Refusal::Internal)?;
        state.prune_ended();
        let Some(pending) = state
            .pending
            .get(id)
            .filter(|pending| pending.phone == *phone)
        else {
            return state
                .ended
                .iter()
                .find(|entry| entry.request_id == id && entry.phone == *phone)
                .ok_or(Refusal::Unknown)?
                .answer_again(&self.computer, key, params);
        };
        if let Some(end) = pending.due() {
            state.finish(id, end);
            return Err(Refusal::ended(end));
        }
        let answer = check_answer(params, key, &pending.notice(&self.computer).binding())?;
        if let Some(end) = pending.due() {
            state.finish(id, end);
            return Err(Refusal::ended(end));
        }
        state.finish(id, End::Answered(answer));
        Ok(())
    }
}

fn is_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn check_answer(
    params: &Value,
    key: Option<&ApprovalKey>,
    binding: &Binding<'_>,
) -> Result<Answer, Refusal> {
    let fields = params.as_object().ok_or(Check::Members)?;
    if fields.len() == 2 && fields.contains_key("answer") {
        return match params["answer"].as_str() {
            Some("decline") => Ok(Answer::Decline),
            Some(_) => Err(Check::Value.into()),
            None => Err(Check::Members.into()),
        };
    }
    if fields.len() != 3 || !(fields.contains_key("statement") && fields.contains_key("signature"))
    {
        return Err(Check::Members.into());
    }
    let statement = params["statement"].as_str().ok_or(Check::Members)?;
    let max_encoded_len = if key.is_some_and(ApprovalKey::is_rsa) {
        RSA_SIGNATURE_LEN.div_ceil(3) * 4
    } else {
        96
    };
    let signature = params["signature"]
        .as_str()
        .filter(|text| text.len() <= max_encoded_len)
        .and_then(|text| STANDARD.decode(text).ok());
    Ok(presence_statement::verify(
        statement.as_bytes(),
        signature.as_deref(),
        key,
        binding,
    )?)
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Unknown,
    Expired,
    AlreadyAnswered,
    Statement(Check),
    Internal,
}

impl From<Check> for Refusal {
    fn from(check: Check) -> Self {
        Self::Statement(check)
    }
}

impl Refusal {
    fn ended(end: End) -> Self {
        if end == End::Expired {
            Self::Expired
        } else {
            Self::Unknown
        }
    }

    fn dispatch(self) -> DispatchOutcome {
        match self {
            Self::Unknown => DispatchOutcome::BuiltinError {
                code: UNKNOWN,
                message: "unknown presence request".into(),
            },
            Self::Expired => DispatchOutcome::BuiltinError {
                code: EXPIRED,
                message: "presence request expired".into(),
            },
            Self::AlreadyAnswered => DispatchOutcome::BuiltinError {
                code: ALREADY_ANSWERED,
                message: "presence request was already answered".into(),
            },
            Self::Statement(check) => DispatchOutcome::BuiltinErrorDetail {
                code: BAD_STATEMENT,
                message: "invalid presence statement".into(),
                detail: json!({"reason": check.name()}),
            },
            Self::Internal => DispatchOutcome::Internal("presence state lock is poisoned".into()),
        }
    }
}

struct Watch(mpsc::Receiver<Vec<u8>>);

#[async_trait::async_trait]
impl ModuleWatch for Watch {
    fn unsubscribe(&mut self) {
        self.0.close();
    }

    async fn next(&mut self) -> Option<Vec<u8>> {
        self.0.recv().await
    }

    async fn closed(&mut self) -> ModuleWatchEnd {
        ModuleWatchEnd::Backpressure
    }
}

#[cfg(test)]
pub(crate) use tests::{desktop_app_presence_cases, desktop_rsa_presence_cases};
#[cfg(test)]
pub(crate) use tests::{signed, statement_from_notice, unsigned};

#[cfg(test)]
mod tests {
    include!("presence_tests.rs");
}
