//! Pending phone and app presence requests and their federation operations.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_store::StoreError;
use fed_core::identity::PublicKey;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_protocol::session::{
    AnyDevicePresenceRequest, PresenceOutcome, PresenceReply, PresenceRequest,
};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::approval_public_key::{fingerprint, ApprovalKey, RSA_SIGNATURE_LEN};
use crate::config_consent::{reply_result, StoreDirectory};
use crate::consent_statement::{CurrentPhone, PhoneDirectory};
use crate::forwarder::DispatchOutcome;
use crate::lock_poison::lock_or_refuse;
use crate::presence_statement::{self, Answer, Binding, Check, Purpose};
use crate::store::{pairing_id, AuditEvent, FedStore, PresenceCandidate};
use crate::subc::LocalManagementCall;
use crate::subscription::{ModuleWatch, ModuleWatchEnd, FED_TARGET_UNAVAILABLE};

pub(crate) const WATCH: &str = "callosum.presence_watch";
pub(crate) const ANSWER: &str = "callosum.presence_answer";
pub(crate) const REQUEST_STATUS: &str = "callosum.presence_request_status";
const MAX_PENDING: usize = 8;
const MAX_HELD: usize = 32;
const MAX_ALERT_LIFECYCLES: usize = MAX_HELD * 2;
const ALERT_CALL_TIMEOUT: Duration = Duration::from_secs(5);
const CONFIRMATION_WAITING: &str = "push.confirmation_waiting";
const CONFIRMATION_ENDED: &str = "push.confirmation_ended";
pub(crate) const MAX_REPLAY_NOTICES: usize = MAX_HELD + MAX_PENDING;
const MAX_ENDED_REFS: usize = 256;
const ENDED_REF_TTL_MS: u64 = 300_000;
const MAX_COMPUTER_NAME_CHARS: usize = 80;
const UNKNOWN: &str = "fed_presence_unknown";
const EXPIRED: &str = "fed_presence_expired";
const ALREADY_ANSWERED: &str = "fed_presence_already_answered";
const BAD_STATEMENT: &str = "fed_presence_bad_statement";

pub(crate) fn watch_params(params: &Value) -> bool {
    params.as_object().is_some_and(|fields| {
        fields.len() == 1 && fields.get("any_device") == Some(&Value::Bool(true))
    })
}

pub(crate) fn add_to_snapshot(snapshot: &mut Value, version: &str, supports_watches: bool) {
    let mut operations = vec![
        json!({"name": ANSWER, "kind": "query"}),
        json!({"name": REQUEST_STATUS, "kind": "query"}),
    ];
    if supports_watches {
        operations.push(json!({"name": WATCH, "kind": "query", "delivery": "watch"}));
    }
    crate::consent_key::add_management_operations(snapshot, version, operations);
}

fn unavailable(reason: &str) -> PresenceReply {
    PresenceReply::new(PresenceOutcome::Unavailable, Some(reason.into()))
}

enum Request {
    Device(PresenceRequest),
    AnyDevice(AnyDevicePresenceRequest),
}

struct RequestFields<'a> {
    id: &'a str,
    asked_by: &'a str,
    summary: &'a str,
    expires_at_ms: u64,
}

impl Request {
    fn fields(&self) -> RequestFields<'_> {
        match self {
            Self::Device(req) => RequestFields {
                id: &req.request_id,
                asked_by: &req.asked_by,
                summary: &req.summary,
                expires_at_ms: req.expires_at_ms,
            },
            Self::AnyDevice(req) => RequestFields {
                id: &req.request_id,
                asked_by: &req.asked_by,
                summary: &req.summary,
                expires_at_ms: req.expires_at_ms,
            },
        }
    }

    fn purpose(&self) -> Purpose {
        match self {
            Self::Device(_) => Purpose::Device,
            Self::AnyDevice(_) => Purpose::AnyDevice,
        }
    }
}

struct RequestResult {
    reply: PresenceReply,
    device: Option<PublicKey>,
    devices_reached: usize,
}

impl RequestResult {
    fn unavailable(reason: &str) -> Self {
        Self {
            reply: unavailable(reason),
            device: None,
            devices_reached: 0,
        }
    }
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

/// Handle the daemon's any-device request without changing device-route replies.
pub async fn handle_daemon_request_any(
    registry: Option<&Arc<PresenceRegistry>>,
    request: AnyDevicePresenceRequest,
    cancel: CancellationToken,
) -> PresenceReply {
    let Some(registry) = registry else {
        return unavailable(
            if display_computer_name(&request.computer_name).is_empty() {
                "bad_request"
            } else {
                "not_ready"
            },
        );
    };
    let mut result = registry
        .request_inner(Request::AnyDevice(request), cancel)
        .await;
    result.reply.device = result.device.map(|peer| peer.fingerprint());
    result.reply
}

fn display_computer_name(name: &str) -> String {
    fed_core::pairing::display_safe(name)
        .chars()
        .take(MAX_COMPUTER_NAME_CHARS)
        .collect()
}

#[derive(Serialize)]
struct RequestNotice<'a> {
    request_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_ref: Option<&'a str>,
    asked_by: &'a str,
    summary: &'a str,
    summary_sha256: &'a str,
    expires_at_ms: u64,
    computer: &'a str,
    device_fingerprint: &'a str,
    pairing_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    any_device: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    computer_name: Option<&'a str>,
}

impl RequestNotice<'_> {
    fn binding(&self) -> Binding<'_> {
        Binding {
            purpose: if self.any_device == Some(true) {
                Purpose::AnyDevice
            } else {
                Purpose::Device
            },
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
    fn notice(self, request_id: &str, request_ref: Option<&str>) -> Vec<u8> {
        let ended = match self {
            Self::Answered(_) => "answered",
            Self::Expired => "expired",
            Self::Withdrawn | Self::KeyRemoved => "withdrawn",
        };
        let mut notice = json!({"request_id": request_id, "ended": ended});
        if let Some(request_ref) = request_ref {
            notice["request_ref"] = request_ref.into();
        }
        notice.to_string().into_bytes()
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
    request: Arc<Request>,
    request_ref: Option<String>,
    recipients: Recipients,
    summary_sha256: String,
    deadline: Instant,
    cancel: CancellationToken,
    finished: oneshot::Sender<RequestResult>,
}

enum Recipients {
    Device(CurrentPhone),
    AnyDevice(Vec<Recipient>),
}

struct Recipient {
    binding: DeviceBinding,
    // Keep devices that saw the notice for audit and late-answer refusals,
    // even if their watch closes or their key is removed before settlement.
    reached: bool,
    active: bool,
}

#[derive(PartialEq, Eq)]
struct DeviceBinding {
    owner: CurrentPhone,
    key_fingerprint: [u8; 32],
}

impl From<PresenceCandidate> for DeviceBinding {
    fn from(device: PresenceCandidate) -> Self {
        Self {
            owner: CurrentPhone {
                peer: device.peer,
                pairing_id: device.pairing_id,
            },
            key_fingerprint: device.key_fingerprint,
        }
    }
}

impl Pending {
    fn notice<'a>(
        &'a self,
        computer: &'a str,
        owner: &'a CurrentPhone,
        fingerprint: &'a str,
    ) -> RequestNotice<'a> {
        let fields = self.request.fields();
        let computer_name = match self.request.as_ref() {
            Request::Device(_) => None,
            Request::AnyDevice(req) => Some(req.computer_name.as_str()),
        };
        RequestNotice {
            request_id: fields.id,
            request_ref: self.request_ref.as_deref(),
            asked_by: fields.asked_by,
            summary: fields.summary,
            summary_sha256: &self.summary_sha256,
            expires_at_ms: fields.expires_at_ms,
            computer,
            device_fingerprint: fingerprint,
            pairing_id: &owner.pairing_id,
            any_device: computer_name.map(|_| true),
            computer_name,
        }
    }

    fn notice_bytes(&self, computer: &str, owner: &CurrentPhone) -> Vec<u8> {
        serde_json::to_vec(&self.notice(computer, owner, &owner.peer.fingerprint()))
            .expect("serialize presence notice")
    }

    fn due(&self) -> Option<End> {
        if self.cancel.is_cancelled() {
            Some(End::Withdrawn)
        } else if Instant::now() >= self.deadline
            || fed_core::time::now_ms() >= self.request.fields().expires_at_ms
        {
            Some(End::Expired)
        } else {
            None
        }
    }
}

struct Ended {
    request_id: String,
    seen_by: Vec<CurrentPhone>,
    winner: Option<CurrentPhone>,
    purpose: Purpose,
    end: End,
    forget_at: Instant,
    // Keep only the binding needed to reverify a signed retry, not the
    // original request text, answer, signature, or key.
    expires_at_ms: u64,
    summary_sha256: String,
}

struct EndedRef {
    request_ref: String,
    devices: Vec<DeviceBinding>,
    expires_at_ms: u64,
    deadline: Instant,
}

impl Ended {
    fn answer_again(
        &self,
        owner: &CurrentPhone,
        computer: &str,
        key: Option<&ApprovalKey>,
        params: &Value,
    ) -> Result<(), Refusal> {
        let End::Answered(previous) = self.end else {
            return Err(Refusal::ended(self.end));
        };
        if self.winner.as_ref() != Some(owner) {
            return Err(Refusal::AlreadyAnswered);
        }
        let binding = Binding {
            purpose: self.purpose,
            computer,
            device_fingerprint: &owner.peer.fingerprint(),
            expires_at_ms: self.expires_at_ms,
            pairing_id: &owner.pairing_id,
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

struct Watching {
    owner: CurrentPhone,
    sender: Sender,
    any_device: bool,
}

impl Watching {
    fn receives(&self, owner: &CurrentPhone, purpose: Purpose) -> bool {
        self.owner == *owner && (purpose == Purpose::Device || self.any_device)
    }
}

#[derive(Default)]
struct State {
    pending: HashMap<String, Pending>,
    // The daemon supplies unique random IDs. Keep recent terminal IDs for late
    // answers and retries without retaining them forever. After eviction, a
    // signed answer can only match a pending request with a future deadline.
    ended: VecDeque<Ended>,
    ended_refs: VecDeque<EndedRef>,
    watches: Vec<Watching>,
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
        let wall_now = fed_core::time::now_ms();
        self.ended_refs.retain(|entry| {
            now.saturating_duration_since(entry.deadline) < Duration::from_millis(ENDED_REF_TTL_MS)
                && wall_now < entry.expires_at_ms.saturating_add(ENDED_REF_TTL_MS)
        });
    }

    fn send(&mut self, owner: &CurrentPhone, purpose: Purpose, bytes: Vec<u8>) -> bool {
        // A watch that has stopped taking notices must reconnect for a fresh
        // list; it cannot hold up the other watches of the same device.
        let mut sent = false;
        self.watches.retain(|watch| {
            if watch.sender.is_closed() {
                return false;
            }
            if !watch.receives(owner, purpose) {
                return true;
            }
            let delivered = watch.sender.try_send(bytes.clone()).is_ok();
            sent |= delivered;
            delivered
        });
        sent
    }

    fn watched(&self, owner: &CurrentPhone, purpose: Purpose) -> bool {
        self.watches
            .iter()
            .any(|watch| watch.receives(owner, purpose) && !watch.sender.is_closed())
    }

    fn forget_closed_watches(&mut self) {
        self.watches.retain(|watch| !watch.sender.is_closed());
        for pending in self.pending.values_mut() {
            if let Recipients::AnyDevice(devices) = &mut pending.recipients {
                for device in devices {
                    device.active &= self
                        .watches
                        .iter()
                        .any(|watch| watch.receives(&device.binding.owner, Purpose::AnyDevice));
                }
            }
        }
    }

    fn pending_for_peer(&self, peer: PublicKey) -> usize {
        self.pending
            .values()
            .filter(|pending| matches!(&pending.recipients, Recipients::Device(owner) if owner.peer == peer))
            .count()
    }

    fn finish_due_holds(&mut self) {
        let due: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(id, pending)| {
                pending.request_ref.as_ref()?;
                Some((id.clone(), pending.due()?))
            })
            .collect();
        for (id, end) in due {
            self.finish(&id, end, None);
        }
    }

    fn finish(&mut self, request_id: &str, end: End, winner: Option<CurrentPhone>) {
        let Some(pending) = self.pending.remove(request_id) else {
            return;
        };
        let purpose = pending.request.purpose();
        self.prune_ended();
        let seen_by = match pending.recipients {
            Recipients::Device(owner) => {
                self.send(&owner, purpose, end.notice(request_id, None));
                vec![owner]
            }
            Recipients::AnyDevice(devices) => {
                let mut seen_by = Vec::new();
                for device in &devices {
                    let owner = &device.binding.owner;
                    if device.active {
                        let notice_end = if winner.is_some() && winner.as_ref() != Some(owner) {
                            End::Withdrawn
                        } else {
                            end
                        };
                        self.send(
                            owner,
                            purpose,
                            notice_end.notice(request_id, pending.request_ref.as_deref()),
                        );
                    }
                    if device.reached {
                        seen_by.push(owner.clone());
                    }
                }
                if let Some(request_ref) = pending.request_ref {
                    if self.ended_refs.len() == MAX_ENDED_REFS {
                        self.ended_refs.pop_front();
                    }
                    self.ended_refs.push_back(EndedRef {
                        request_ref,
                        devices: devices.into_iter().map(|device| device.binding).collect(),
                        expires_at_ms: pending.request.fields().expires_at_ms,
                        deadline: pending.deadline,
                    });
                }
                seen_by
            }
        };
        let reply = RequestResult {
            reply: end.reply(),
            device: winner.as_ref().map(|owner| owner.peer),
            devices_reached: seen_by
                .iter()
                .map(|owner| owner.peer)
                .collect::<HashSet<_>>()
                .len(),
        };
        if self.ended.len() == 1024 {
            self.ended.pop_front();
        }
        self.ended.push_back(Ended {
            request_id: request_id.to_owned(),
            seen_by,
            winner,
            purpose,
            end,
            forget_at: Instant::now() + Duration::from_secs(300),
            expires_at_ms: pending.request.fields().expires_at_ms,
            summary_sha256: pending.summary_sha256,
        });
        let _ = pending.finished.send(reply);
    }

    fn withdraw_key(&mut self, owner: &CurrentPhone) {
        let mut targeted = Vec::new();
        let mut groups = Vec::new();
        for (id, pending) in &mut self.pending {
            match &mut pending.recipients {
                Recipients::Device(target) if target == owner => targeted.push(id.clone()),
                Recipients::AnyDevice(devices) => {
                    if let Some(device) = devices
                        .iter_mut()
                        .find(|d| d.binding.owner == *owner && d.active)
                    {
                        device.active = false;
                        groups.push(End::KeyRemoved.notice(id, pending.request_ref.as_deref()));
                    }
                }
                _ => {}
            }
        }
        for id in targeted {
            self.finish(&id, End::KeyRemoved, None);
        }
        for notice in groups {
            self.send(owner, Purpose::AnyDevice, notice);
        }
    }
}

struct ConfirmationAlert {
    client: Weak<dyn LocalManagementCall>,
    runtime: tokio::runtime::Handle,
    slot: Arc<OwnedSemaphorePermit>,
    device: String,
    request_ref: String,
    waiting_event_ms: u64,
}

impl ConfirmationAlert {
    fn spawn_call(&self, operation: &'static str, params: Value) {
        let client = self.client.clone();
        let slot = Arc::clone(&self.slot);
        let request_ref = self.request_ref.clone();
        self.runtime.spawn(async move {
            // Both calls share the reserved slot, even if they overlap or the
            // waiting call outlives the hold. A withdrawal never queues behind it.
            let _slot = slot;
            let Some(client) = client.upgrade() else {
                log_alert(operation, &request_ref, "management_unavailable");
                return;
            };
            let body = json!({"method": operation, "params": params})
                .to_string()
                .into_bytes();
            let result = tokio::time::timeout(
                ALERT_CALL_TIMEOUT,
                client.call_management_with_error("prefrontal", body, ALERT_CALL_TIMEOUT),
            )
            .await;
            match result {
                Ok(Ok(reply)) => match reply_result(&reply) {
                    Ok(result) => log_alert(operation, &request_ref, alert_status(&result)),
                    Err(error) => log_alert(
                        operation,
                        &request_ref,
                        error.code.as_deref().unwrap_or("unexpected_reply"),
                    ),
                },
                Ok(Err(error)) => log_alert(
                    operation,
                    &request_ref,
                    error.code.as_deref().unwrap_or("call_failed"),
                ),
                Err(_) => log_alert(operation, &request_ref, "timed_out"),
            }
        });
    }
}

impl Drop for ConfirmationAlert {
    fn drop(&mut self) {
        let event_ms = fed_core::time::now_ms().max(self.waiting_event_ms.saturating_add(1));
        self.spawn_call(
            CONFIRMATION_ENDED,
            json!({"device": self.device, "request_ref": self.request_ref, "event_ms": event_ms}),
        );
    }
}

fn alert_status(reply: &Value) -> &'static str {
    match reply.get("status").and_then(Value::as_str) {
        Some("sent") => "sent",
        Some("retry_scheduled") => "retry_scheduled",
        Some("withdrawn") => "withdrawn",
        Some("not_sent") => "not_sent",
        Some("wire_unavailable") => "wire_unavailable",
        Some("submit_indeterminate") => "submit_indeterminate",
        _ => "unexpected_reply",
    }
}

fn log_alert(operation: &str, request_ref: &str, outcome: &str) {
    tracing::info!(target: "presence", operation, request_ref_prefix = %&request_ref[..8], outcome, "confirmation phone alert");
}

pub struct PresenceRegistry {
    store: Arc<FedStore>,
    directory: StoreDirectory,
    computer: String,
    release_proven: Box<dyn Fn(PublicKey) -> bool + Send + Sync>,
    request_ref_key: [u8; 32],
    alert_client: Option<Weak<dyn LocalManagementCall>>,
    alert_slots: Arc<Semaphore>,
    // Keep key lookup and use ordered with removal so a request or answer
    // cannot use a key it read before the removal committed.
    key_gate: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<State>,
}

impl PresenceRegistry {
    pub(crate) fn new(
        store: Arc<FedStore>,
        computer: PublicKey,
        alert_client: Option<Weak<dyn LocalManagementCall>>,
        release_proven: impl Fn(PublicKey) -> bool + Send + Sync + 'static,
    ) -> Arc<Self> {
        static REQUEST_REF_KEY: OnceLock<[u8; 32]> = OnceLock::new();
        Arc::new(Self {
            directory: StoreDirectory::new(Arc::clone(&store)),
            store,
            computer: computer.to_hex(),
            release_proven: Box::new(release_proven),
            request_ref_key: *REQUEST_REF_KEY.get_or_init(rand::random),
            alert_client,
            alert_slots: Arc::new(Semaphore::new(MAX_ALERT_LIFECYCLES)),
            key_gate: Arc::default(),
            state: Mutex::default(),
        })
    }

    fn request_ref(&self, id: &str) -> String {
        use aws_lc_rs::hmac;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.request_ref_key);
        hex::encode(&hmac::sign(&key, id.as_bytes()).as_ref()[..16])
    }

    /// Ask the device and return its first valid answer or the terminal reason.
    pub async fn request(
        self: &Arc<Self>,
        req: PresenceRequest,
        cancel: CancellationToken,
    ) -> PresenceReply {
        self.request_inner(Request::Device(req), cancel).await.reply
    }

    async fn request_inner(
        self: &Arc<Self>,
        mut req: Request,
        cancel: CancellationToken,
    ) -> RequestResult {
        let (cancel, _withdraw_on_drop) = if let Request::AnyDevice(req) = &mut req {
            req.computer_name = display_computer_name(&req.computer_name);
            // Once the daemon stops awaiting an any-device answer, that
            // request is withdrawn, but the detached task still settles it.
            let cancel = cancel.child_token();
            let withdraw_on_drop = cancel.clone().drop_guard();
            (cancel, Some(withdraw_on_drop))
        } else {
            (cancel, None)
        };
        // Keep settlement and audit running if the caller stops awaiting us.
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
        req: Arc<Request>,
        cancel: CancellationToken,
    ) -> RequestResult {
        let fields = req.fields();
        if !is_id(fields.id)
            || matches!(req.as_ref(), Request::Device(req) if !is_id(&req.device))
            || matches!(req.as_ref(), Request::AnyDevice(req) if req.computer_name.is_empty())
            || fields.summary.is_empty()
            || fields.summary.chars().count() > 200
        {
            return RequestResult::unavailable("bad_request");
        }
        let key_guard = self.key_gate.lock().await;
        let (recipients, candidates) = match req.as_ref() {
            Request::Device(req) => match self.target_device(&req.device).await {
                Ok(owner) => (Recipients::Device(owner), Vec::new()),
                Err(reason) => return RequestResult::unavailable(reason),
            },
            Request::AnyDevice(_) => match self.any_candidates().await {
                Ok(owners) => (Recipients::AnyDevice(Vec::new()), owners),
                Err(reason) => return RequestResult::unavailable(reason),
            },
        };
        let remaining = Duration::from_millis(
            fields
                .expires_at_ms
                .saturating_sub(fed_core::time::now_ms()),
        );
        let Some(deadline) = Instant::now().checked_add(remaining) else {
            return RequestResult::unavailable("bad_request");
        };
        let (finished, end) = oneshot::channel();
        let request_ref =
            (req.purpose() == Purpose::AnyDevice).then(|| self.request_ref(fields.id));
        let pending = Pending {
            summary_sha256: format!(
                "sha256:{}",
                hex::encode(Sha256::digest(fields.summary.as_bytes()))
            ),
            request: Arc::clone(&req),
            request_ref: request_ref.clone(),
            recipients,
            deadline,
            cancel: cancel.clone(),
            finished,
        };
        let unreached_phones = match self.insert(pending, candidates) {
            Ok(phones) => phones,
            Err(reason) => return RequestResult::unavailable(reason),
        };
        drop(key_guard);
        let alerts: Vec<_> = match (req.as_ref(), request_ref.as_deref()) {
            (Request::AnyDevice(req), Some(request_ref)) => unreached_phones
                .into_iter()
                .filter_map(|peer| {
                    self.start_confirmation_alert(req, request_ref, || peer.fingerprint())
                })
                .collect(),
            _ => Vec::new(),
        };
        let result = self.wait_for_end(&req, cancel, deadline, end).await;
        drop(alerts);
        result
    }

    async fn wait_for_end(
        &self,
        req: &Arc<Request>,
        cancel: CancellationToken,
        deadline: Instant,
        mut end: oneshot::Receiver<RequestResult>,
    ) -> RequestResult {
        let id = req.fields().id;
        let terminal = tokio::select! {
            outcome = &mut end => return outcome.unwrap_or_else(|_| RequestResult::unavailable("internal")),
            () = cancel.cancelled() => End::Withdrawn,
            () = tokio::time::sleep_until(deadline) => End::Expired,
        };
        {
            let Ok(mut state) = lock_or_refuse(&self.state) else {
                return RequestResult::unavailable("internal");
            };
            if state
                .pending
                .get(id)
                .is_some_and(|pending| Arc::ptr_eq(&pending.request, req))
            {
                state.finish(id, terminal, None);
            }
        }
        end.await
            .unwrap_or_else(|_| RequestResult::unavailable("internal"))
    }

    fn start_confirmation_alert(
        &self,
        req: &AnyDevicePresenceRequest,
        request_ref: &str,
        device: impl FnOnce() -> String,
    ) -> Option<ConfirmationAlert> {
        let client = self.alert_client.as_ref()?;
        let Ok(slot) = Arc::clone(&self.alert_slots).try_acquire_owned() else {
            log_alert(CONFIRMATION_WAITING, request_ref, "at_capacity");
            return None;
        };
        let alert = ConfirmationAlert {
            client: client.clone(),
            runtime: tokio::runtime::Handle::current(),
            slot: Arc::new(slot),
            device: device(),
            request_ref: request_ref.to_owned(),
            waiting_event_ms: fed_core::time::now_ms(),
        };
        alert.spawn_call(
            CONFIRMATION_WAITING,
            json!({
                "device": alert.device,
                "computer": self.computer,
                "computer_name": display_computer_name(&req.computer_name),
                "request_ref": request_ref,
                "expires_at_ms": req.expires_at_ms,
                "event_ms": alert.waiting_event_ms,
            }),
        );
        Some(alert)
    }

    fn current_device(&self, fingerprint: &str) -> Option<CurrentPhone> {
        self.directory
            .current_phone(fingerprint)
            .filter(|phone| (self.release_proven)(phone.peer))
            .or_else(|| self.directory.current_app(fingerprint))
    }

    fn has_key(&self, owner: &CurrentPhone) -> bool {
        self.directory
            .approval_key(owner.peer, &owner.pairing_id)
            .is_some()
    }

    async fn target_device(self: &Arc<Self>, device: &str) -> Result<CurrentPhone, &'static str> {
        let registry = Arc::clone(self);
        let fingerprint = device.to_ascii_lowercase();
        crate::blocking::run_blocking("presence device lookup", move || {
            let owner = registry
                .current_device(&fingerprint)
                .ok_or("not_release_proven")?;
            if !registry.has_key(&owner) {
                return Err("no_key");
            }
            Ok(owner)
        })
        .await
        .unwrap_or(Err("not_release_proven"))
    }

    async fn any_candidates(&self) -> Result<Vec<PresenceCandidate>, &'static str> {
        let store = Arc::clone(&self.store);
        crate::blocking::run_blocking("presence candidates lookup", move || {
            store.presence_candidates(None)
        })
        .await
        .map_err(|_| "internal")?
        .map_err(|_| "internal")
    }

    fn current_candidate(&self, owner: &CurrentPhone) -> Option<PresenceCandidate> {
        self.store
            .presence_candidates(Some(owner.peer))
            .ok()?
            .into_iter()
            .find(|candidate| {
                candidate.pairing_id == owner.pairing_id
                    && (!candidate.phone || (self.release_proven)(owner.peer))
            })
    }

    fn insert(
        &self,
        mut pending: Pending,
        candidates: Vec<PresenceCandidate>,
    ) -> Result<Vec<PublicKey>, &'static str> {
        let mut state = lock_or_refuse(&self.state).map_err(|_| "internal")?;
        state.finish_due_holds();
        state.prune_ended();
        let id = pending.request.fields().id.to_owned();
        if state.pending.contains_key(&id)
            || state.ended.iter().any(|entry| entry.request_id == id)
            || pending.request_ref.as_ref().is_some_and(|reference| {
                state
                    .ended_refs
                    .iter()
                    .any(|entry| &entry.request_ref == reference)
            })
        {
            return Err("bad_request");
        }
        state.forget_closed_watches();
        let purpose = pending.request.purpose();
        let mut unreached_phones = Vec::new();
        match &pending.recipients {
            Recipients::Device(owner) => {
                if !state.watched(owner, purpose) {
                    return Err("not_connected");
                }
                if state.pending_for_peer(owner.peer) >= MAX_PENDING {
                    return Err("busy");
                }
                state.send(owner, purpose, pending.notice_bytes(&self.computer, owner));
            }
            Recipients::AnyDevice(_) => {
                if !candidates.iter().any(|owner| owner.opted_in) {
                    return Err("not_connected");
                }
                if let Some(end) = pending.due() {
                    return Err(if end == End::Expired {
                        "timed_out"
                    } else {
                        "withdrawn"
                    });
                }
                if state
                    .pending
                    .values()
                    .filter(|entry| entry.request_ref.is_some())
                    .count()
                    >= MAX_HELD
                {
                    return Err("busy");
                }
                // An unchanged pairing and key may opt in after the request
                // starts. A newly paired or re-keyed device cannot join it.
                pending.recipients = Recipients::AnyDevice(
                    candidates
                        .into_iter()
                        .map(|candidate| {
                            let can_alert = candidate.phone && candidate.opted_in;
                            let can_notify = candidate.opted_in
                                && (!candidate.phone || (self.release_proven)(candidate.peer));
                            let binding = DeviceBinding::from(candidate);
                            let owner = &binding.owner;
                            let reached = can_notify
                                && state.send(
                                    owner,
                                    purpose,
                                    pending.notice_bytes(&self.computer, owner),
                                );
                            if can_alert && !reached {
                                unreached_phones.push(owner.peer);
                            }
                            Recipient {
                                binding,
                                reached,
                                active: reached,
                            }
                        })
                        .collect(),
                );
            }
        }
        state.pending.insert(id, pending);
        Ok(unreached_phones)
    }

    async fn audit(&self, req: &Request, result: &RequestResult, started: Instant) {
        let store = Arc::clone(&self.store);
        let outcome = match result.reply.outcome {
            PresenceOutcome::Verified => "verified",
            PresenceOutcome::Declined => "declined",
            PresenceOutcome::Unavailable => "unavailable",
        };
        let mut detail = json!({"asked_by": req.fields().asked_by, "reason": result.reply.reason});
        let peer_fingerprint = match req {
            Request::Device(req) if is_id(&req.device) => req.device.to_ascii_lowercase(),
            Request::Device(_) => String::new(),
            Request::AnyDevice(_) => {
                detail["any_device"] = true.into();
                detail["devices_reached"] = result.devices_reached.into();
                result
                    .device
                    .map(|peer| peer.fingerprint())
                    .unwrap_or_default()
            }
        };
        let event = AuditEvent {
            ts_unix_ms: fed_core::time::now_ms(),
            peer_fingerprint,
            incarnation: String::new(),
            seq: 0,
            module: "callosum".to_owned(),
            tool: "presence_request".to_owned(),
            decision: "allowed".to_owned(),
            outcome: Some(outcome.to_owned()),
            duration_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            detail: Some(detail.to_string()),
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
                let mut state = lock_or_refuse(&registry.state)
                    .map_err(|error| StoreError::Backend(error.to_string()))?;
                state.withdraw_key(&CurrentPhone {
                    peer,
                    pairing_id: pairing_id(registry.store.incarnation(), counter),
                });
            }
            Ok(removed)
        })
        .await
        .map_err(|error| StoreError::Backend(error.to_string()))?
    }

    pub(crate) async fn watch_opts(
        self: &Arc<Self>,
        peer: PublicKey,
        counter: Option<u64>,
        any_device: bool,
    ) -> Result<Box<dyn ModuleWatch>, &'static str> {
        let counter = counter.ok_or("fed_not_exposed")?;
        let key_guard = Arc::clone(&self.key_gate).lock_owned().await;
        let registry = Arc::clone(self);
        crate::blocking::run_blocking("presence watch", move || {
            // Keep the remembered choice and replay ordered with key removal
            // and other watch opens even if the opening task is cancelled.
            let _key_guard = key_guard;
            if !registry
                .store
                .presence_set_opt_in(peer, counter, any_device)
                .map_err(|_| FED_TARGET_UNAVAILABLE)?
            {
                return Err("fed_not_exposed");
            }
            let owner = CurrentPhone {
                peer,
                pairing_id: pairing_id(registry.store.incarnation(), counter),
            };
            registry.open_watch(owner, any_device)
        })
        .await
        .map_err(|_| FED_TARGET_UNAVAILABLE)?
    }

    fn open_watch(
        &self,
        owner: CurrentPhone,
        any_device: bool,
    ) -> Result<Box<dyn ModuleWatch>, &'static str> {
        let binding = any_device
            .then(|| self.current_candidate(&owner))
            .flatten()
            .filter(|candidate| candidate.opted_in)
            .map(DeviceBinding::from);
        let mut state = lock_or_refuse(&self.state).map_err(|_| FED_TARGET_UNAVAILABLE)?;
        // A reconnect can replay the whole hold set alongside its own
        // device-route requests before the transport starts reading.
        let (sender, receiver) = mpsc::channel(MAX_REPLAY_NOTICES);
        state.forget_closed_watches();
        state.finish_due_holds();
        for pending in state
            .pending
            .values_mut()
            .filter(|entry| entry.due().is_none())
        {
            match &mut pending.recipients {
                Recipients::Device(target) if target == &owner => {}
                Recipients::Device(_) => continue,
                Recipients::AnyDevice(devices) => {
                    let Some(device) = devices
                        .iter_mut()
                        .find(|d| Some(&d.binding) == binding.as_ref())
                    else {
                        continue;
                    };
                    device.reached = true;
                    device.active = true;
                }
            }
            sender
                .try_send(pending.notice_bytes(&self.computer, &owner))
                .expect("initial notices fit the watch queue");
        }
        state.watches.push(Watching {
            owner,
            sender,
            any_device,
        });
        Ok(Box::new(Watch(receiver)))
    }

    pub(crate) async fn serve_request_status(
        self: &Arc<Self>,
        peer: PublicKey,
        counter: Option<u64>,
        body: &[u8],
    ) -> DispatchOutcome {
        let reference = serde_json::from_slice::<Value>(body).ok().and_then(|call| {
            let params = call["params"].as_object()?;
            let reference = params.get("request_ref")?.as_str()?;
            (params.len() == 1
                && reference.len() == 32
                && reference
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| reference.to_owned())
        });
        let (Some(counter), Some(reference)) = (counter, reference) else {
            return status_response("unknown");
        };
        let key_guard = Arc::clone(&self.key_gate).lock_owned().await;
        let registry = Arc::clone(self);
        match crate::blocking::run_blocking("presence request status", move || {
            let _key_guard = key_guard;
            registry.request_status(peer, counter, &reference)
        })
        .await
        {
            Ok(status) => status,
            Err(error) => DispatchOutcome::Internal(error.to_string()),
        }
    }

    fn request_status(&self, peer: PublicKey, counter: u64, reference: &str) -> DispatchOutcome {
        let owner = CurrentPhone {
            peer,
            pairing_id: pairing_id(self.store.incarnation(), counter),
        };
        let Some(binding) = self.current_candidate(&owner).map(DeviceBinding::from) else {
            return status_response("unknown");
        };
        let Ok(mut state) = lock_or_refuse(&self.state) else {
            return DispatchOutcome::Internal("presence state is unavailable".into());
        };
        state.finish_due_holds();
        state.prune_ended();
        if state.pending.values().any(|entry| {
            entry.request_ref.as_deref() == Some(reference)
                && matches!(&entry.recipients, Recipients::AnyDevice(devices) if devices.iter().any(|d| d.binding == binding))
        }) {
            status_response("open")
        } else if state.ended_refs.iter().any(|entry| entry.request_ref == reference && entry.devices.contains(&binding)) {
            status_response("ended")
        } else {
            status_response("unknown")
        }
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
            .filter(|pending| match &pending.recipients {
                Recipients::Device(owner) => owner == phone,
                Recipients::AnyDevice(devices) => key.is_some_and(|key| {
                    state.watched(phone, Purpose::AnyDevice)
                        && self.current_candidate(phone).is_some_and(|candidate| {
                            candidate.opted_in
                                && fingerprint(key.as_bytes()) == candidate.key_fingerprint
                                && devices.iter().any(|d| {
                                    d.active
                                        && d.binding.owner == *phone
                                        && d.binding.key_fingerprint == candidate.key_fingerprint
                                })
                        })
                }),
            })
        else {
            return state
                .ended
                .iter()
                .find(|entry| entry.request_id == id && entry.seen_by.contains(phone))
                .ok_or(Refusal::Unknown)?
                .answer_again(phone, &self.computer, key, params);
        };
        if let Some(end) = pending.due() {
            state.finish(id, end, None);
            return Err(Refusal::ended(end));
        }
        let fingerprint = phone.peer.fingerprint();
        let answer = check_answer(
            params,
            key,
            &pending
                .notice(&self.computer, phone, &fingerprint)
                .binding(),
        )?;
        if let Some(end) = pending.due() {
            state.finish(id, end, None);
            return Err(Refusal::ended(end));
        }
        if pending.request.purpose() == Purpose::AnyDevice
            && !state.watched(phone, Purpose::AnyDevice)
        {
            return Err(Refusal::Unknown);
        }
        state.finish(id, End::Answered(answer), Some(phone.clone()));
        Ok(())
    }
}

fn status_response(state: &str) -> DispatchOutcome {
    DispatchOutcome::Response {
        body: json!({"state": state}).to_string().into_bytes(),
        binary: false,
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
