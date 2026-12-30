//! Pending phone and app presence requests and their federation operations.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use cortexkit_causes::Text;
use cortexkit_store::StoreError;
use fed_core::approval_key::State as KeyState;
use fed_core::identity::PublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::PresenceReviewRequest;
use subc_protocol::session::{
    AnyDevicePresenceRequest, PresenceOutcome, PresenceReply, PresenceRequest,
    PresenceReviewOutcome,
};
use tokio::sync::{mpsc, oneshot, watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::approval_public_key::{fingerprint, ApprovalKey, KeyKind, RSA_SIGNATURE_LEN};
use crate::config_consent::{reply_result, StoreDirectory};
use crate::consent_statement::{CurrentPhone, VerifiedProof};
use crate::forwarder::{DispatchOutcome, ServingDrain};
use crate::lock_poison::lock_or_refuse;
use crate::presence_statement::{self, Answer, Binding, Check, Purpose, ReviewScope};
use crate::roster::DeviceClass;
use crate::store::{pairing_id, AuditEvent, FedStore, PresenceCandidate, PresenceDevice};
use crate::subc::LocalManagementCall;
use crate::subscription::{ModuleWatch, ModuleWatchEnd, FED_TARGET_UNAVAILABLE};

pub(crate) const WATCH: &str = "callosum.presence_watch";
pub(crate) const ANSWER: &str = "callosum.presence_answer";
pub(crate) const REQUEST_STATUS: &str = "callosum.presence_request_status";
const MAX_PENDING: usize = 8;
const MAX_HELD: usize = 32;
const MAX_ALERT_LIFECYCLES: usize = MAX_HELD * 2;
const ALERT_CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Least time a request must have left for an alert after a lost connection.
/// Handing the alert over can take [`ALERT_CALL_TIMEOUT`], and the person then
/// has to open the app, which connects and shows the request. With less time
/// the alert would lead to a request that is gone.
const LATE_ALERT_MIN_LEFT: Duration = Duration::from_secs(10);
const CONFIRMATION_WAITING: &str = "push.confirmation_waiting";
const CONFIRMATION_ENDED: &str = "push.confirmation_ended";
const MAX_REPLAY_NOTICES: usize = MAX_HELD + MAX_PENDING;
/// Tells a watch opened with `marks` that every request still open was sent.
const REPLAYED_MARK: &[u8] = br#"{"replayed":true}"#;
/// Room for a full replay and the mark after it. The replay is queued in one
/// go, before anything reads the queue. A watch opened with `results` has
/// room for the replayed verdicts on top.
const MAX_QUEUED_NOTICES: usize = MAX_REPLAY_NOTICES + 1;
const MAX_ENDED_REFS: usize = 256;
const ENDED_REF_TTL_MS: u64 = 300_000;
const MAX_COMPUTER_NAME_CHARS: usize = 80;
const UNKNOWN: &str = "fed_presence_unknown";
const EXPIRED: &str = "fed_presence_expired";
const ALREADY_ANSWERED: &str = "fed_presence_already_answered";
const BAD_STATEMENT: &str = "fed_presence_bad_statement";
const MAX_REVIEW_BYTES: usize = 65_536;
const MAX_WORDS_BYTES: usize = 4096;
const WORDS_RELAY_QUEUE_BYTES: usize =
    MAX_REPLAY_NOTICES * (MAX_WORDS_BYTES + b",\"words\":".len());
const MAX_ENCODED_REVIEW_BYTES: usize = (MAX_REVIEW_BYTES * 4).div_ceil(3);
// Repeated header strings fit inside the canonical byte cap. Leave room for
// transport-only fields, identity bindings, and JSON member names.
const MAX_REVIEW_NOTICE_BYTES: usize = MAX_ENCODED_REVIEW_BYTES + MAX_REVIEW_BYTES + 1024;
const REVIEW_RELAY_QUEUE_BYTES: usize =
    MAX_REPLAY_NOTICES * MAX_REVIEW_NOTICE_BYTES + REPLAYED_MARK.len();
/// Keep manifest advertisement and review watch opt-in in step.
pub const REVIEWS_ADVERTISED: bool = true;
/// Keep the daemon manifest and federation hello in step.
pub const PRESENCE_WORDS_SERVED: bool = true;
/// Keep the daemon manifest and federation hello in step.
pub const PRESENCE_RESULTS_SERVED: bool = true;

mod results;

#[derive(Clone, Copy, Default)]
pub(crate) struct WatchOptions {
    pub(crate) any_device: bool,
    pub(crate) review_cap: Option<u64>,
    /// Send the time left with every request, and a mark after the replay.
    /// Never stored: it says how this watch is served, not what it may get.
    pub(crate) marks: bool,
    /// Send display words if they fit this watch's body cap. Never stored.
    pub(crate) words_cap: Option<u64>,
    /// Send the service's verdict on this device's signed answers. Never stored.
    pub(crate) results: bool,
}

/// `marks`, `words` and `results` are known only if our hello listed the
/// respective feature.
pub(crate) fn watch_params(
    params: &Value,
    peer_max_body_bytes: u64,
    marks_advertised: bool,
    words_advertised: bool,
    results_advertised: bool,
) -> WatchOptions {
    parse_watch_params(
        params,
        peer_max_body_bytes,
        REVIEWS_ADVERTISED,
        marks_advertised,
        words_advertised,
        results_advertised,
    )
}

fn parse_watch_params(
    params: &Value,
    cap: u64,
    reviews_advertised: bool,
    marks_advertised: bool,
    words_advertised: bool,
    results_advertised: bool,
) -> WatchOptions {
    let Some(fields) = params.as_object() else {
        return WatchOptions::default();
    };
    if fields.iter().any(|(name, value)| {
        value != &Value::Bool(true)
            || !(name == "any_device"
                || (reviews_advertised && name == "reviews")
                || (marks_advertised && name == "marks")
                || (words_advertised && name == "words")
                || (results_advertised && name == "results"))
    }) {
        return WatchOptions::default();
    }
    WatchOptions {
        any_device: fields.contains_key("any_device"),
        review_cap: fields.contains_key("reviews").then_some(cap),
        marks: fields.contains_key("marks"),
        words_cap: fields.contains_key("words").then_some(cap),
        results: fields.contains_key("results"),
    }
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

/// Log why a read failed and name the failure to the daemon. A device or
/// computer must never be told "no such request" or "no key" because of it:
/// those answers are final, and the same read can succeed a moment later.
fn read_failed(read: &str, error: impl std::fmt::Display) -> &'static str {
    tracing::warn!(target: "presence", operation = read, %error,
        "a read for a confirmation request failed");
    "internal"
}

fn unavailable(reason: &str) -> PresenceReply {
    PresenceReply::new(PresenceOutcome::Unavailable, Some(reason.into()))
}

enum Request {
    Device(PresenceRequest),
    AnyDevice(AnyDevicePresenceRequest),
    DeviceReview(PresenceRequest),
    AnyDeviceReview(AnyDevicePresenceRequest),
}

struct ReviewData<'a> {
    computer_name: &'a str,
    opened_by: &'a str,
    encoded: &'a str,
    digest: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CanonicalReview {
    format: String,
    computer_name: String,
    asked_by: String,
    opened_by: String,
    request_id: String,
    expires_at_ms: u64,
    summary: String,
    review: ReviewBody,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReviewBody {
    format: String,
    title: String,
    sections: Vec<ReviewSection>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReviewSection {
    heading: String,
    entries: Vec<ReviewEntry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReviewEntry {
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

impl ReviewData<'_> {
    fn valid(&self, fields: RequestFields<'_>) -> bool {
        if self.encoded.len() > MAX_ENCODED_REVIEW_BYTES || self.digest.len() != 64 {
            return false;
        }
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(self.encoded) else {
            return false;
        };
        if bytes.len() > MAX_REVIEW_BYTES || hex::encode(Sha256::digest(&bytes)) != self.digest {
            return false;
        }
        let Ok(doc) = serde_json::from_slice::<CanonicalReview>(&bytes) else {
            return false;
        };
        doc.format == "operator-review-canonical/v1"
            && doc.review.format == "operator-review/v1"
            && doc.review.title == fields.summary
            && doc.computer_name == self.computer_name
            && doc.asked_by == fields.asked_by
            && doc.opened_by == self.opened_by
            && doc.request_id == fields.id
            && doc.expires_at_ms == fields.expires_at_ms
            && doc.summary == fields.summary
            && serde_jcs::to_vec(&doc).is_ok_and(|jcs| jcs == bytes)
    }
}

struct RequestFields<'a> {
    id: &'a str,
    asked_by: &'a str,
    summary: &'a str,
    expires_at_ms: u64,
}

impl Request {
    fn daemon_words(&self) -> Option<Value> {
        match self {
            Self::Device(req) | Self::DeviceReview(req) => req.words.clone(),
            Self::AnyDevice(req) | Self::AnyDeviceReview(req) => req.words.clone(),
        }
    }

    fn from_review(request: PresenceReviewRequest) -> Option<Self> {
        match request {
            PresenceReviewRequest::Device(req) => Some(Self::DeviceReview(req)),
            PresenceReviewRequest::AnyDevice(req) => Some(Self::AnyDeviceReview(req)),
            _ => None,
        }
    }

    fn fields(&self) -> RequestFields<'_> {
        match self {
            Self::Device(req) | Self::DeviceReview(req) => RequestFields {
                id: &req.request_id,
                asked_by: &req.asked_by,
                summary: &req.summary,
                expires_at_ms: req.expires_at_ms,
            },
            Self::AnyDevice(req) | Self::AnyDeviceReview(req) => RequestFields {
                id: &req.request_id,
                asked_by: &req.asked_by,
                summary: &req.summary,
                expires_at_ms: req.expires_at_ms,
            },
        }
    }

    fn review(&self) -> Option<ReviewData<'_>> {
        match self {
            Self::DeviceReview(req) => Some(ReviewData {
                computer_name: req.computer_name.as_deref()?,
                opened_by: req.opened_by.as_deref()?,
                encoded: req.review.as_deref()?,
                digest: req.review_digest.as_deref()?,
            }),
            Self::AnyDeviceReview(req) => Some(ReviewData {
                computer_name: &req.computer_name,
                opened_by: req.opened_by.as_deref()?,
                encoded: req.review.as_deref()?,
                digest: req.review_digest.as_deref()?,
            }),
            _ => None,
        }
    }

    fn computer_name(&self) -> Option<&str> {
        match self {
            Self::Device(_) => None,
            Self::DeviceReview(req) => req.computer_name.as_deref(),
            Self::AnyDevice(req) | Self::AnyDeviceReview(req) => Some(&req.computer_name),
        }
    }

    fn target(&self) -> Option<&str> {
        match self {
            Self::Device(req) | Self::DeviceReview(req) => Some(&req.device),
            _ => None,
        }
    }

    fn purpose(&self) -> Purpose {
        match self {
            Self::Device(_) => Purpose::Device,
            Self::AnyDevice(_) => Purpose::AnyDevice,
            Self::DeviceReview(_) => Purpose::Review(ReviewScope::Device),
            Self::AnyDeviceReview(_) => Purpose::Review(ReviewScope::Any),
        }
    }

    fn is_any(&self) -> bool {
        matches!(
            self.purpose(),
            Purpose::AnyDevice | Purpose::Review(ReviewScope::Any)
        )
    }
}

struct RequestResult {
    reply: PresenceReply,
    proof: Option<VerifiedProof>,
    device: Option<PublicKey>,
    devices_reached: usize,
}

impl RequestResult {
    fn unavailable(reason: &str) -> Self {
        Self {
            reply: unavailable(reason),
            proof: None,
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
    handle_daemon_request_with_proof(registry, request, cancel)
        .await
        .0
}

/// Handle a device request, with proof beside a verified reply.
pub async fn handle_daemon_request_with_proof(
    registry: Option<&Arc<PresenceRegistry>>,
    request: PresenceRequest,
    cancel: CancellationToken,
) -> (PresenceReply, Option<VerifiedProof>) {
    match registry {
        Some(registry) => {
            let result = registry
                .request_inner(Request::Device(request), cancel)
                .await;
            (result.reply, result.proof)
        }
        None => (unavailable("not_ready"), None),
    }
}

/// Handle the daemon's any-device request without changing device-route replies.
pub async fn handle_daemon_request_any(
    registry: Option<&Arc<PresenceRegistry>>,
    request: AnyDevicePresenceRequest,
    cancel: CancellationToken,
) -> PresenceReply {
    handle_daemon_request_any_with_proof(registry, request, cancel)
        .await
        .0
}

/// Handle an any-device request, with proof from the device that approved it.
pub async fn handle_daemon_request_any_with_proof(
    registry: Option<&Arc<PresenceRegistry>>,
    request: AnyDevicePresenceRequest,
    cancel: CancellationToken,
) -> (PresenceReply, Option<VerifiedProof>) {
    let Some(registry) = registry else {
        return (
            unavailable(
                if display_computer_name(&request.computer_name).is_empty() {
                    "bad_request"
                } else {
                    "not_ready"
                },
            ),
            None,
        );
    };
    let mut result = registry
        .request_inner(Request::AnyDevice(request), cancel)
        .await;
    result.reply.device = result.device.map(|peer| peer.fingerprint());
    (result.reply, result.proof)
}

/// Settle a review from the SDK; it binds the outcome to the original request.
pub async fn handle_daemon_request_review(
    registry: Option<&Arc<PresenceRegistry>>,
    request: PresenceReviewRequest,
    cancel: CancellationToken,
) -> PresenceReviewOutcome {
    handle_daemon_request_review_with_proof(registry, request, cancel)
        .await
        .0
}

/// Settle either review scope, with proof beside a verified outcome.
pub async fn handle_daemon_request_review_with_proof(
    registry: Option<&Arc<PresenceRegistry>>,
    request: PresenceReviewRequest,
    cancel: CancellationToken,
) -> (PresenceReviewOutcome, Option<VerifiedProof>) {
    match registry {
        Some(registry) => registry.request_review(request, cancel).await,
        None => (
            PresenceReviewOutcome::Unavailable {
                reason: "not_ready".into(),
            },
            None,
        ),
    }
}

fn display_computer_name(name: &str) -> String {
    fed_core::pairing::display_safe(name)
        .chars()
        .take(MAX_COMPUTER_NAME_CHARS)
        .collect()
}

fn validate_words(words: &Value) -> Result<(), &'static str> {
    if serde_json::to_string(words)
        .map_err(|_| "invalid_json")?
        .len()
        > MAX_WORDS_BYTES
    {
        return Err("too_large");
    }
    match Text::from_json(words) {
        Ok(Text::Phrase(phrase)) if phrase.module.is_some() => Ok(()),
        Ok(Text::Phrase(_)) => Err("missing_module"),
        Ok(_) => Err("not_a_phrase"),
        Err(_) => Err("invalid_phrase"),
    }
}

#[derive(Serialize)]
struct RequestNotice<'a> {
    request_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_ref: Option<&'a str>,
    asked_by: &'a str,
    summary: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    words: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary_sha256: Option<&'a str>,
    expires_at_ms: u64,
    computer: &'a str,
    device_fingerprint: &'a str,
    pairing_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    any_device: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    computer_name: Option<&'a str>,
    // A review carries its own `remaining_ms`, for every watch.
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_ms: Option<u64>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    review: Option<ReviewNotice<'a>>,
}

#[derive(Serialize)]
struct ReviewNotice<'a> {
    review: &'a str,
    review_digest: &'a str,
    opened_by: &'a str,
    remaining_ms: u64,
    scope: ReviewScope,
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
    words: Option<Value>,
    request_ref: Option<String>,
    recipients: Recipients,
    digest: String,
    deadline: Instant,
    now_ms: fn() -> u64,
    cancel: CancellationToken,
    finished: oneshot::Sender<RequestResult>,
    alerts: Weak<Alerts>,
}

/// One request's alerts. Dropping one tells Agent Coordination to withdraw it
/// from the phone, so the task that waits for the request owns them all.
type Alerts = Mutex<Vec<ConfirmationAlert>>;

enum Recipients {
    Device(CurrentPhone),
    AnyDevice(Vec<Recipient>),
}

struct Recipient {
    binding: DeviceBinding,
    // Keep devices that saw the notice for audit and late-answer refusals,
    // even if their watch closes or their key is removed before settlement.
    reached: bool,
    // A reached device that may still answer. Closing its watch does not clear
    // this flag, because the answer can arrive just after; losing the key does.
    active: bool,
    phone: bool,
    // This phone got its one alert for the request, or the attempt was dropped.
    alerted: bool,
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
        marks: bool,
    ) -> RequestNotice<'a> {
        let fields = self.request.fields();
        let remaining_ms = fields.expires_at_ms.saturating_sub((self.now_ms)());
        let review = self.request.review().map(|data| ReviewNotice {
            review: data.encoded,
            review_digest: data.digest,
            opened_by: data.opened_by,
            remaining_ms,
            scope: if self.request.is_any() {
                ReviewScope::Any
            } else {
                ReviewScope::Device
            },
        });
        RequestNotice {
            request_id: fields.id,
            request_ref: self.request_ref.as_deref(),
            asked_by: fields.asked_by,
            summary: fields.summary,
            words: None,
            summary_sha256: review.is_none().then_some(&self.digest),
            expires_at_ms: fields.expires_at_ms,
            computer,
            device_fingerprint: fingerprint,
            pairing_id: &owner.pairing_id,
            any_device: self.request.is_any().then_some(true),
            computer_name: self.request.computer_name(),
            remaining_ms: (marks && review.is_none()).then_some(remaining_ms),
            review,
        }
    }

    fn binding<'a>(
        &'a self,
        computer: &'a str,
        owner: &'a CurrentPhone,
        fingerprint: &'a str,
    ) -> Binding<'a> {
        let fields = self.request.fields();
        Binding {
            purpose: self.request.purpose(),
            computer,
            device_fingerprint: fingerprint,
            expires_at_ms: fields.expires_at_ms,
            pairing_id: &owner.pairing_id,
            request_id: fields.id,
            digest: &self.digest,
        }
    }

    fn notice_bytes(&self, computer: &str, owner: &CurrentPhone, options: WatchOptions) -> Vec<u8> {
        let fingerprint = owner.peer.fingerprint();
        let mut notice = self.notice(computer, owner, &fingerprint, options.marks);
        if let (Some(cap), Some(words)) = (options.words_cap, &self.words) {
            notice.words = Some(words);
            let bytes = serde_json::to_vec(&notice).expect("serialize presence notice");
            if bytes.len() as u64 <= cap {
                return bytes;
            }
            // Display words must not stop an otherwise fitting notice.
            notice.words = None;
        }
        serde_json::to_vec(&notice).expect("serialize presence notice")
    }

    fn remaining(&self) -> Duration {
        let fields = self.request.fields();
        Duration::from_millis(fields.expires_at_ms.saturating_sub((self.now_ms)()))
            .min(self.deadline.saturating_duration_since(Instant::now()))
    }

    fn due(&self) -> Option<End> {
        if self.cancel.is_cancelled() {
            Some(End::Withdrawn)
        } else if Instant::now() >= self.deadline
            || (self.now_ms)() >= self.request.fields().expires_at_ms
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
    // Set while the service's verdict on the winner's answer can be passed on.
    signed: Option<results::SignedAnswer>,
    purpose: Purpose,
    end: End,
    forget_at: Instant,
    // Keep only the binding needed to reverify a signed retry, not the
    // original request text, answer, signature, or key.
    expires_at_ms: u64,
    digest: String,
}

/// The device whose answer settled a request, and what it signed.
struct Winner {
    owner: CurrentPhone,
    proof: Option<VerifiedProof>,
    signed: Option<results::SignedAnswer>,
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
        now_ms: u64,
    ) -> Result<(), Refusal> {
        if matches!(self.purpose, Purpose::Review(_))
            && params.get("statement").is_some()
            && now_ms >= self.expires_at_ms
        {
            return Err(Refusal::Expired);
        }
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
            digest: &self.digest,
        };
        if check_answer(params, key, &binding)?.decision == previous {
            Ok(())
        } else {
            Err(Refusal::AlreadyAnswered)
        }
    }
}

type Sender = mpsc::Sender<Vec<u8>>;

struct Watching {
    id: u64,
    owner: CurrentPhone,
    sender: Sender,
    options: WatchOptions,
    // Open shared requests and reviews whose notice this watch took.
    sent: HashSet<String>,
    // Removing the device's key also cleared the opt-in this watch opened
    // with, so the watch gets no shared request until the app opens a new one.
    opt_in_cleared: bool,
}

impl Watching {
    fn receives(&self, owner: &CurrentPhone, purpose: Purpose) -> bool {
        self.owner == *owner
            && match purpose {
                Purpose::Device => true,
                Purpose::AnyDevice => self.options.any_device,
                Purpose::Review(_) => self.options.review_cap.is_some(),
            }
    }

    fn fits_review(&self, owner: &CurrentPhone, byte_len: usize) -> bool {
        self.owner == *owner && review_fits(self.options.review_cap, byte_len)
    }
}

fn review_fits(cap: Option<u64>, byte_len: usize) -> bool {
    cap.is_some_and(|cap| byte_len as u64 <= cap)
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
    next_watch: u64,
    // Woken when a request for one device ends.
    device_request_ended: Arc<Notify>,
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

    /// Send a notice to the device's watches with each watch's display options.
    fn send(
        &mut self,
        owner: &CurrentPhone,
        purpose: Purpose,
        bytes: impl Fn(WatchOptions) -> Vec<u8>,
    ) -> bool {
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
            let delivered = watch.sender.try_send(bytes(watch.options)).is_ok();
            sent |= delivered;
            delivered
        });
        sent
    }

    fn send_shared(
        &mut self,
        owner: &CurrentPhone,
        request_id: &str,
        bytes: impl Fn(WatchOptions) -> Vec<u8>,
    ) -> bool {
        let sent = self.send(owner, Purpose::AnyDevice, bytes);
        // A watch that could not take the notice is gone from the list now.
        for watch in &mut self.watches {
            if watch.receives(owner, Purpose::AnyDevice) {
                watch.sent.insert(request_id.to_owned());
            }
        }
        sent
    }

    fn watched(&self, owner: &CurrentPhone, purpose: Purpose) -> bool {
        self.watches
            .iter()
            .any(|watch| watch.receives(owner, purpose) && !watch.sender.is_closed())
    }

    fn review_watched(&self, owner: &CurrentPhone, bytes: &[u8]) -> bool {
        self.watches
            .iter()
            .any(|watch| !watch.sender.is_closed() && watch.fits_review(owner, bytes.len()))
    }

    fn send_review(
        &mut self,
        owner: &CurrentPhone,
        request_id: &str,
        plain: &[u8],
        with_words: impl Fn(WatchOptions) -> Vec<u8>,
    ) -> bool {
        let mut sent = false;
        self.watches.retain_mut(|watch| {
            if watch.sender.is_closed() {
                return false;
            }
            if !watch.fits_review(owner, plain.len()) {
                return true;
            }
            let bytes = if watch.options.words_cap.is_some() {
                with_words(watch.options)
            } else {
                plain.to_vec()
            };
            if watch.sender.try_send(bytes).is_err() {
                return false;
            }
            watch.sent.insert(request_id.to_owned());
            sent = true;
            true
        });
        sent
    }

    fn send_end(
        &mut self,
        owner: &CurrentPhone,
        purpose: Purpose,
        request_id: &str,
        bytes: Vec<u8>,
    ) {
        if !matches!(purpose, Purpose::Review(_)) {
            self.send(owner, purpose, |_| bytes.clone());
            for watch in &mut self.watches {
                if watch.owner == *owner {
                    watch.sent.remove(request_id);
                }
            }
            return;
        }
        self.watches.retain_mut(|watch| {
            !watch.sender.is_closed()
                && (watch.owner != *owner
                    || !watch.sent.remove(request_id)
                    || watch.sender.try_send(bytes.clone()).is_ok())
        });
    }

    fn forget_closed_watches(&mut self) {
        self.watches.retain(|watch| !watch.sender.is_closed());
    }

    fn device_request_open(&self, owner: &CurrentPhone) -> bool {
        self.pending.values().any(
            |pending| matches!(&pending.recipients, Recipients::Device(target) if target == owner),
        )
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

    fn finish(&mut self, request_id: &str, end: End, winner: Option<Winner>) {
        let Some(pending) = self.pending.remove(request_id) else {
            return;
        };
        let (winner, proof, signed) = match winner {
            Some(winner) => (Some(winner.owner), winner.proof, winner.signed),
            None => (None, None, None),
        };
        let purpose = pending.request.purpose();
        self.prune_ended();
        let seen_by = match pending.recipients {
            Recipients::Device(owner) => {
                self.device_request_ended.notify_waiters();
                self.send_end(&owner, purpose, request_id, end.notice(request_id, None));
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
                        self.send_end(
                            owner,
                            purpose,
                            request_id,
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
            proof,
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
            signed,
            purpose,
            end,
            forget_at: Instant::now() + Duration::from_secs(300),
            expires_at_ms: pending.request.fields().expires_at_ms,
            digest: pending.digest,
        });
        self.keep_latest_answers();
        // The service can send its verdict as soon as it has the proof, so
        // the answer is kept above before the proof goes out.
        let _ = pending.finished.send(reply);
    }

    /// Take the device out of every shared request it was sent. Each is bound
    /// to the key the device held then.
    fn withdraw_shared(&mut self, owner: &CurrentPhone) {
        let mut groups = Vec::new();
        for (id, pending) in &mut self.pending {
            let Recipients::AnyDevice(devices) = &mut pending.recipients else {
                continue;
            };
            if let Some(device) = devices
                .iter_mut()
                .find(|d| d.binding.owner == *owner && d.active)
            {
                device.active = false;
                groups.push((
                    id.clone(),
                    pending.request.purpose(),
                    End::KeyRemoved.notice(id, pending.request_ref.as_deref()),
                ));
            }
        }
        for (id, purpose, notice) in groups {
            self.send_end(owner, purpose, &id, notice);
        }
    }

    /// The device's key was removed: nothing sent to it can be answered.
    fn key_removed(&mut self, owner: &CurrentPhone) {
        let targeted: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                matches!(&pending.recipients, Recipients::Device(target) if target == owner)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in targeted {
            self.finish(&id, End::KeyRemoved, None);
        }
        self.withdraw_shared(owner);
        self.forget_answers_of(owner);
        for watch in &mut self.watches {
            let opted_in = watch.options.any_device || watch.options.review_cap.is_some();
            watch.opt_in_cleared |= opted_in && watch.owner == *owner;
        }
    }

    /// The device has a new key. The store cleared its opt-in with the old
    /// one, so an open watch would look healthy and never be sent another
    /// shared request. Ending it makes the app open a new one, which records
    /// the opt-in under the new key and replays what is still open.
    fn key_written(&mut self, owner: &CurrentPhone, state: KeyState) {
        if state != KeyState::AlreadyRegistered {
            self.forget_answers_of(owner);
        }
        match state {
            KeyState::AlreadyRegistered => {}
            // The first key of a pairing leaves the opt-in alone. Only a watch
            // that opted in and lived through a removal has lost it.
            KeyState::Registered => self
                .watches
                .retain(|watch| watch.owner != *owner || !watch.opt_in_cleared),
            // A request for this one device is not tied to a key, so it stays
            // open and the new key can answer it.
            KeyState::Replaced => {
                self.withdraw_shared(owner);
                self.watches.retain(|watch| watch.owner != *owner);
            }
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

/// One question about an introduced computer that waits for its answer now.
struct IntroductionAsked {
    question: String,
    introducer: PublicKey,
}

/// Leaves the introducer's own devices out of one question for as long as it's
/// kept, see [`PresenceRegistry::introduction_asked`].
pub(crate) struct IntroductionQuestion {
    registry: Arc<PresenceRegistry>,
    asked: Arc<IntroductionAsked>,
}

impl Drop for IntroductionQuestion {
    fn drop(&mut self) {
        crate::lock_poison::lock(&self.registry.introductions)
            .retain(|asked| !Arc::ptr_eq(asked, &self.asked));
    }
}

pub struct PresenceRegistry {
    store: Arc<FedStore>,
    introductions: Mutex<Vec<Arc<IntroductionAsked>>>,
    directory: StoreDirectory,
    computer: String,
    drain: Arc<ServingDrain>,
    release_proven: Box<dyn Fn(PublicKey) -> bool + Send + Sync>,
    request_ref_key: [u8; 32],
    now_ms: fn() -> u64,
    alert_client: Option<Weak<dyn LocalManagementCall>>,
    alert_slots: Arc<Semaphore>,
    // Keep key lookup and use ordered with removal so a request or answer
    // cannot use a key it read before the removal committed.
    key_gate: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<State>,
    /// Tells every waiting request to look whether its time is over.
    pub(crate) clock_looks: watch::Sender<()>,
    // Work that outlives the call that started it, which shutdown waits for.
    tasks: TaskTracker,
    stopping: CancellationToken,
}

impl crate::android_proof::WaitingAnswers for PresenceRegistry {
    fn block_answers(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.key_gate.blocking_lock()
    }

    fn key_lost(&self, peer: PublicKey, pairing_id: String) {
        // A poisoned state refuses every answer and watch by itself.
        if let Ok(mut state) = lock_or_refuse(&self.state) {
            state.key_removed(&CurrentPhone { peer, pairing_id });
        }
    }
}

impl PresenceRegistry {
    pub(crate) fn new(
        store: Arc<FedStore>,
        computer: PublicKey,
        alert_client: Option<Weak<dyn LocalManagementCall>>,
        drain: Arc<ServingDrain>,
        release_proven: impl Fn(PublicKey) -> bool + Send + Sync + 'static,
    ) -> Arc<Self> {
        static REQUEST_REF_KEY: OnceLock<[u8; 32]> = OnceLock::new();
        let registry = Arc::new(Self {
            directory: StoreDirectory::new(Arc::clone(&store)),
            store,
            introductions: Mutex::default(),
            computer: computer.to_hex(),
            drain,
            release_proven: Box::new(release_proven),
            request_ref_key: *REQUEST_REF_KEY.get_or_init(rand::random),
            now_ms: fed_core::time::now_ms,
            alert_client,
            alert_slots: Arc::new(Semaphore::new(MAX_ALERT_LIFECYCLES)),
            key_gate: Arc::default(),
            state: Mutex::default(),
            clock_looks: watch::Sender::default(),
            tasks: TaskTracker::new(),
            stopping: CancellationToken::new(),
        });
        registry
            .store
            .management_signals
            .android_proofs()
            .connect_presence(Arc::downgrade(&registry) as _);
        registry
    }

    /// Finish the registry's work before the process ends: withdraw the open
    /// requests, whose daemon is gone or going, and wait up to `budget` for
    /// their audit rows and for posted notices. Returns whether all finished.
    pub async fn drain(&self, budget: Duration) -> bool {
        self.stopping.cancel();
        self.tasks.close();
        tokio::time::timeout(budget, self.tasks.wait())
            .await
            .is_ok()
    }

    /// End the requests whose time is over by the wall clock. For the moment when
    /// the computer wakes up: their own timers can have stood still.
    pub(crate) fn look_at_clock(&self) {
        self.clock_looks.send_replace(());
    }

    /// Run `work` in the background, where shutdown waits for it.
    pub(crate) fn spawn_tracked(
        &self,
        work: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        self.tasks.spawn(work);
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
        handle_daemon_request_with_proof(Some(self), req, cancel)
            .await
            .0
    }

    async fn request_review(
        self: &Arc<Self>,
        request: PresenceReviewRequest,
        cancel: CancellationToken,
    ) -> (PresenceReviewOutcome, Option<VerifiedProof>) {
        let Some(req) = Request::from_review(request) else {
            return (
                PresenceReviewOutcome::Unavailable {
                    reason: "not_supported".into(),
                },
                None,
            );
        };
        let result = self.request_inner(req, cancel).await;
        match (result.reply.outcome, result.device) {
            (PresenceOutcome::Verified, Some(peer)) => (
                PresenceReviewOutcome::Verified {
                    device: peer.fingerprint(),
                },
                result.proof,
            ),
            (PresenceOutcome::Declined, Some(peer)) => (
                PresenceReviewOutcome::Declined {
                    device: peer.fingerprint(),
                },
                None,
            ),
            _ => (
                PresenceReviewOutcome::Unavailable {
                    reason: result.reply.reason.unwrap_or_else(|| "internal".into()),
                },
                None,
            ),
        }
    }

    async fn request_inner(
        self: &Arc<Self>,
        req: Request,
        cancel: CancellationToken,
    ) -> RequestResult {
        let words = req.daemon_words();
        self.request_with_words(req, words, cancel).await
    }

    async fn request_with_words(
        self: &Arc<Self>,
        mut req: Request,
        words: Option<Value>,
        cancel: CancellationToken,
    ) -> RequestResult {
        let words = words.filter(|words| match validate_words(words) {
            Ok(()) => true,
            Err(reason) => {
                tracing::warn!(target: "presence", reason, "Ignoring malformed presence request words");
                false
            }
        });
        if let Request::AnyDevice(req) = &mut req {
            req.computer_name = display_computer_name(&req.computer_name);
        }
        let (cancel, _withdraw_on_drop) = if !matches!(req, Request::Device(_)) {
            // Once the daemon stops awaiting an any-device or review answer, that
            // request is withdrawn, but the detached task still settles it.
            let cancel = cancel.child_token();
            let withdraw_on_drop = cancel.clone().drop_guard();
            (cancel, Some(withdraw_on_drop))
        } else {
            (cancel, None)
        };
        // Keep settlement and audit running if the caller stops awaiting us.
        let registry = Arc::clone(self);
        let (reply, settled) = oneshot::channel();
        self.tasks.spawn(async move {
            let started = Instant::now();
            let req = Arc::new(req);
            let result = registry.run_request(Arc::clone(&req), words, cancel).await;
            let event = audit_event(&req, &result, started);
            // A review can be large; the audit row does not need it.
            drop(req);
            // The device was already told that its answer counted. Release the
            // daemon now rather than after a commit that may wait for others.
            let _ = reply.send(result);
            registry.append_audit(event).await;
        });
        settled
            .await
            .unwrap_or_else(|_| RequestResult::unavailable("internal"))
    }

    async fn run_request(
        self: &Arc<Self>,
        req: Arc<Request>,
        words: Option<Value>,
        cancel: CancellationToken,
    ) -> RequestResult {
        let fields = req.fields();
        let target = req.target();
        let review = req.review();
        if !is_id(fields.id)
            || target.is_some_and(|device| !is_id(device))
            || matches!(req.as_ref(), Request::AnyDevice(req) if req.computer_name.is_empty())
            || (matches!(req.purpose(), Purpose::Review(_))
                && !review.as_ref().is_some_and(|data| data.valid(req.fields())))
            || fields.summary.is_empty()
            || fields.summary.chars().count() > 200
        {
            return RequestResult::unavailable("bad_request");
        }
        let key_guard = self.key_gate.lock().await;
        // A device that connects later, or gets a late alert, has to be among the
        // recipients that are chosen here.
        let left_out = match self.left_out(fields.summary).await {
            Ok(devices) => devices,
            Err(reason) => return RequestResult::unavailable(reason),
        };
        let (recipients, candidates) = match target {
            Some(device) => match self.target_device(device).await {
                Ok(owner) if left_out.contains(&owner.peer) => {
                    return RequestResult::unavailable("not_connected")
                }
                Ok(owner) => (Recipients::Device(owner), Vec::new()),
                Err(reason) => return RequestResult::unavailable(reason),
            },
            None => match self.any_candidates().await {
                Ok(mut owners) => {
                    owners.retain(|candidate| !left_out.contains(&candidate.peer));
                    (Recipients::AnyDevice(Vec::new()), owners)
                }
                Err(reason) => return RequestResult::unavailable(reason),
            },
        };
        let remaining = Duration::from_millis(fields.expires_at_ms.saturating_sub((self.now_ms)()));
        let Some(deadline) = Instant::now().checked_add(remaining) else {
            return RequestResult::unavailable("bad_request");
        };
        let (finished, end) = oneshot::channel();
        let alerts = Arc::<Alerts>::default();
        let request_ref = req.is_any().then(|| self.request_ref(fields.id));
        let pending = Pending {
            digest: match review {
                Some(data) => data.digest.to_owned(),
                None => format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(fields.summary.as_bytes()))
                ),
            },
            request: Arc::clone(&req),
            words,
            request_ref: request_ref.clone(),
            recipients,
            deadline,
            now_ms: self.now_ms,
            cancel: cancel.clone(),
            finished,
            alerts: Arc::downgrade(&alerts),
        };
        let unreached_phones = match self.insert(pending, candidates) {
            Ok(phones) => phones,
            Err(reason) => return RequestResult::unavailable(reason),
        };
        drop(key_guard);
        if let (Some(computer_name), Some(request_ref)) =
            (req.computer_name(), request_ref.as_deref())
        {
            let started: Vec<_> = unreached_phones
                .into_iter()
                .filter_map(|peer| {
                    self.start_confirmation_alert(
                        computer_name,
                        fields.expires_at_ms,
                        request_ref,
                        || peer.fingerprint(),
                    )
                })
                .collect();
            alerts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .extend(started);
        }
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
        let mut looks = self.clock_looks.subscribe();
        let over = async {
            loop {
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => return,
                    Ok(()) = looks.changed() => {
                        if (self.now_ms)() >= req.fields().expires_at_ms {
                            return;
                        }
                    }
                }
            }
        };
        let terminal = tokio::select! {
            outcome = &mut end => return outcome.unwrap_or_else(|_| RequestResult::unavailable("internal")),
            () = cancel.cancelled() => End::Withdrawn,
            () = self.stopping.cancelled() => End::Withdrawn,
            () = over => End::Expired,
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
        computer_name: &str,
        expires_at_ms: u64,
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
                "computer_name": display_computer_name(computer_name),
                "request_ref": request_ref,
                "expires_at_ms": expires_at_ms,
                "event_ms": alert.waiting_event_ms,
            }),
        );
        Some(alert)
    }

    /// The device a request names, or why it cannot be asked.
    fn find_target(
        &self,
        fingerprint: &str,
    ) -> Result<Result<CurrentPhone, &'static str>, StoreError> {
        let phone = self
            .directory
            .find_device(fingerprint, DeviceClass::Phone)?
            .filter(|phone| (self.release_proven)(phone.peer));
        let owner = match phone {
            Some(phone) => Some(phone),
            None => self.directory.find_device(fingerprint, DeviceClass::App)?,
        };
        let Some(owner) = owner else {
            return Ok(Err("not_release_proven"));
        };
        if self
            .store
            .consent_key(owner.peer, &owner.pairing_id)?
            .is_none()
        {
            return Ok(Err("no_key"));
        }
        Ok(Ok(owner))
    }

    async fn target_device(self: &Arc<Self>, device: &str) -> Result<CurrentPhone, &'static str> {
        const READ: &str = "presence device lookup";
        let registry = Arc::clone(self);
        let fingerprint = device.to_ascii_lowercase();
        crate::blocking::run_blocking(READ, move || registry.find_target(&fingerprint))
            .await
            .map_err(|error| read_failed(READ, error))?
            .map_err(|error| read_failed(READ, error))?
    }

    /// Says that `question` asks about a computer that `introducer` introduced. Until
    /// the returned value is dropped, a request with this text doesn't go to devices
    /// that the introducer itself added here or whose approval key it vouched for: with
    /// a permission for apps alone it could otherwise say yes to its own introductions.
    ///
    /// The text has to do, because the service names neither the module nor the
    /// operation in a request, and promises to pass the text on unchanged. If
    /// something else ever asks the same question at the same time, it only reaches
    /// fewer devices.
    pub(crate) fn introduction_asked(
        self: &Arc<Self>,
        question: &str,
        introducer: PublicKey,
    ) -> IntroductionQuestion {
        let asked = Arc::new(IntroductionAsked {
            question: question.to_owned(),
            introducer,
        });
        crate::lock_poison::lock(&self.introductions).push(Arc::clone(&asked));
        IntroductionQuestion {
            registry: Arc::clone(self),
            asked,
        }
    }

    #[cfg(test)]
    pub(crate) fn introductions_asked(&self) -> Vec<(String, PublicKey)> {
        crate::lock_poison::lock(&self.introductions)
            .iter()
            .map(|asked| (asked.question.clone(), asked.introducer))
            .collect()
    }

    /// The devices that may not answer a request with this text. An unreadable store
    /// ends the request, because then nobody knows whom to leave out.
    async fn left_out(&self, question: &str) -> Result<HashSet<PublicKey>, &'static str> {
        const READ: &str = "devices of an introducer";
        let introducers: Vec<_> = crate::lock_poison::lock(&self.introductions)
            .iter()
            .filter(|asked| asked.question == question)
            .map(|asked| asked.introducer)
            .collect();
        if introducers.is_empty() {
            return Ok(HashSet::new());
        }
        let store = Arc::clone(&self.store);
        crate::blocking::run_blocking(READ, move || {
            let mut devices = HashSet::new();
            for introducer in introducers {
                devices.extend(store.remote_pair_devices_of(introducer)?);
            }
            Ok::<_, StoreError>(devices)
        })
        .await
        .map_err(|error| read_failed(READ, error))?
        .map_err(|error| read_failed(READ, error))
    }

    async fn any_candidates(&self) -> Result<Vec<PresenceCandidate>, &'static str> {
        const READ: &str = "presence candidates lookup";
        let store = Arc::clone(&self.store);
        crate::blocking::run_blocking(READ, move || store.presence_candidates(None))
            .await
            .map_err(|error| read_failed(READ, error))?
            .map_err(|error| read_failed(READ, error))
    }

    /// What the store holds for the pairing that admitted a session. A phone
    /// counts as a candidate only while its session proves a release build.
    fn session_device(
        &self,
        peer: PublicKey,
        counter: u64,
    ) -> Result<Option<PresenceDevice>, StoreError> {
        let mut device = self.store.presence_device(peer, counter)?;
        if let Some(device) = &mut device {
            device.candidate = device
                .candidate
                .take()
                .filter(|candidate| !candidate.phone || (self.release_proven)(peer));
        }
        Ok(device)
    }

    fn insert(
        &self,
        mut pending: Pending,
        candidates: Vec<PresenceCandidate>,
    ) -> Result<Vec<PublicKey>, &'static str> {
        let mut state = lock_or_refuse(&self.state).map_err(|_| "internal")?;
        // No device can join any more, so nothing could answer. Checked with
        // the state locked: a request that gets in before the drain notice is
        // seen by the watches that then decide whether to stay open.
        if self.drain.is_draining() {
            return Err("not_ready");
        }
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
        let is_review = matches!(purpose, Purpose::Review(_));
        let mut unreached_phones = Vec::new();
        match &pending.recipients {
            Recipients::Device(owner) => {
                let notice = |options| pending.notice_bytes(&self.computer, owner, options);
                let review_bytes = is_review.then(|| notice(WatchOptions::default()));
                if review_bytes.as_ref().is_some_and(|bytes| {
                    state.watched(owner, Purpose::Device) && !state.review_watched(owner, bytes)
                }) {
                    return Err("review_unsupported");
                }
                if !state.watched(owner, purpose) {
                    return Err("not_connected");
                }
                if state.pending_for_peer(owner.peer) >= MAX_PENDING {
                    return Err("busy");
                }
                if let Some(bytes) = review_bytes {
                    if let Some(end) = pending.due() {
                        return Err(terminal_reason(end));
                    }
                    if !state.send_review(owner, &id, &bytes, notice) {
                        return Err("not_connected");
                    }
                } else {
                    state.send(owner, purpose, notice);
                }
            }
            Recipients::AnyDevice(_) => {
                if !candidates.iter().any(|candidate| {
                    if !is_review {
                        return candidate.opted_in;
                    }
                    let owner = CurrentPhone {
                        peer: candidate.peer,
                        pairing_id: candidate.pairing_id.clone(),
                    };
                    let bytes =
                        pending.notice_bytes(&self.computer, &owner, WatchOptions::default());
                    review_fits(candidate.review_cap, bytes.len())
                        || ((!candidate.phone || (self.release_proven)(candidate.peer))
                            && state.review_watched(&owner, &bytes))
                }) {
                    // Tell the caller when a device is there but can't show
                    // the review: waiting for a connection would not help.
                    let connected = candidates.iter().any(|candidate| {
                        let owner = CurrentPhone {
                            peer: candidate.peer,
                            pairing_id: candidate.pairing_id.clone(),
                        };
                        (!candidate.phone || (self.release_proven)(candidate.peer))
                            && state.watched(&owner, Purpose::Device)
                    });
                    return Err(if is_review && connected {
                        "review_unsupported"
                    } else {
                        "not_connected"
                    });
                }
                if let Some(end) = pending.due() {
                    return Err(terminal_reason(end));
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
                            let phone = candidate.phone;
                            let current = !phone || (self.release_proven)(candidate.peer);
                            let (opted_in, review_cap) = (candidate.opted_in, candidate.review_cap);
                            let binding = DeviceBinding::from(candidate);
                            let owner = &binding.owner;
                            let notice =
                                |options| pending.notice_bytes(&self.computer, owner, options);
                            let (can_alert, reached) = if is_review {
                                let bytes = notice(WatchOptions::default());
                                (
                                    review_fits(review_cap, bytes.len()),
                                    current && state.send_review(owner, &id, &bytes, notice),
                                )
                            } else {
                                (
                                    opted_in,
                                    opted_in && current && state.send_shared(owner, &id, notice),
                                )
                            };
                            let alerted = phone && can_alert && !reached;
                            if alerted {
                                unreached_phones.push(owner.peer);
                            }
                            Recipient {
                                binding,
                                reached,
                                active: reached,
                                phone,
                                alerted,
                            }
                        })
                        .collect(),
                );
            }
        }
        state.pending.insert(id, pending);
        Ok(unreached_phones)
    }

    async fn append_audit(&self, event: AuditEvent) {
        let store = Arc::clone(&self.store);
        match crate::blocking::run_blocking("presence audit", move || store.append_audit(&event))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(target: "presence", %error,
                    "could not write the audit row of a confirmation request")
            }
            Err(error) => tracing::warn!(target: "presence", %error,
                "the task that writes the audit row of a confirmation request failed"),
        }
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
                state.key_removed(&CurrentPhone {
                    peer,
                    pairing_id: pairing_id(registry.store.incarnation(), counter),
                });
            }
            Ok(removed)
        })
        .await
        .map_err(|error| StoreError::Backend(error.to_string()))?
    }

    /// Store a new approval key in order with answers, removals and watch
    /// opens, so no answer verifies with a key that was already replaced.
    /// `stored` names what the write did and for which pairing, or `None` when
    /// it stored nothing.
    pub(crate) async fn write_key<T: Send + 'static>(
        self: &Arc<Self>,
        peer: PublicKey,
        write: impl FnOnce(&FedStore) -> Result<T, StoreError> + Send + 'static,
        stored: impl FnOnce(&T) -> Option<(KeyState, String)> + Send + 'static,
    ) -> Result<T, StoreError> {
        let key_guard = Arc::clone(&self.key_gate).lock_owned().await;
        let registry = Arc::clone(self);
        crate::blocking::run_blocking("approval key write", move || {
            // The blocking task can outlive the caller. Keep the guard until
            // the write and the in-memory withdrawal have both finished.
            let _key_guard = key_guard;
            let written = write(&registry.store)?;
            if let Some((state, pairing_id)) = stored(&written) {
                // The key is stored either way. A poisoned state refuses every
                // answer and watch by itself.
                if let Ok(mut presence) = lock_or_refuse(&registry.state) {
                    presence.key_written(&CurrentPhone { peer, pairing_id }, state);
                }
            }
            Ok(written)
        })
        .await
        .map_err(|error| StoreError::Backend(error.to_string()))?
    }

    pub(crate) async fn watch_opts(
        self: &Arc<Self>,
        peer: PublicKey,
        counter: Option<u64>,
        options: WatchOptions,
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
                .presence_set_opt_in(peer, counter, options.any_device, options.review_cap)
                .map_err(watch_failed)?
            {
                return Err("fed_not_exposed");
            }
            registry.open_watch(peer, counter, options)
        })
        .await
        .map_err(watch_failed)?
    }

    fn open_watch(
        self: &Arc<Self>,
        peer: PublicKey,
        counter: u64,
        options: WatchOptions,
    ) -> Result<Box<dyn ModuleWatch>, &'static str> {
        let owner = CurrentPhone {
            peer,
            pairing_id: pairing_id(self.store.incarnation(), counter),
        };
        let device = if options.any_device || options.review_cap.is_some() || options.results {
            // Without this record the watch would open and silently leave out
            // every held request, so the device must open it again instead.
            self.session_device(peer, counter).map_err(watch_failed)?
        } else {
            None
        };
        let (key, candidate) = device.map_or((None, None), |device| (device.key, device.candidate));
        let binding = candidate.map(|candidate| {
            (
                candidate.opted_in,
                candidate.review_cap,
                DeviceBinding::from(candidate),
            )
        });
        let mut state = lock_or_refuse(&self.state).map_err(|_| FED_TARGET_UNAVAILABLE)?;
        // A reconnect can replay the whole hold set alongside its own
        // device-route requests before the transport starts reading.
        let (sender, receiver) = mpsc::channel(queued_notices(options.results));
        state.next_watch += 1;
        let id = state.next_watch;
        let mut watch = Watching {
            id,
            owner,
            sender,
            options,
            sent: HashSet::new(),
            opt_in_cleared: false,
        };
        state.forget_closed_watches();
        state.finish_due_holds();
        for (request_id, pending) in state
            .pending
            .iter_mut()
            .filter(|(_, entry)| entry.due().is_none())
        {
            let purpose = pending.request.purpose();
            if !watch.receives(&watch.owner, purpose) {
                continue;
            }
            let bytes = pending.notice_bytes(&self.computer, &watch.owner, options);
            let is_review = matches!(purpose, Purpose::Review(_));
            if is_review && !watch.fits_review(&watch.owner, bytes.len()) {
                continue;
            }
            match &mut pending.recipients {
                Recipients::Device(target) if target == &watch.owner => {}
                Recipients::Device(_) => continue,
                Recipients::AnyDevice(devices) => {
                    let Some((opted_in, cap, binding)) = binding.as_ref() else {
                        continue;
                    };
                    if (is_review && *cap != options.review_cap) || (!is_review && !opted_in) {
                        continue;
                    }
                    let Some(device) = devices.iter_mut().find(|d| &d.binding == binding) else {
                        continue;
                    };
                    device.reached = true;
                    device.active = true;
                }
            }
            watch
                .sender
                .try_send(bytes)
                .expect("initial notices fit the watch queue");
            if is_review || pending.request.is_any() {
                watch.sent.insert(request_id.clone());
            }
        }
        if options.results {
            let key = key.map(|key| fingerprint(key.as_bytes()));
            for verdict in state.verdicts_for(&watch.owner, key, (self.now_ms)()) {
                watch
                    .sender
                    .try_send(verdict)
                    .expect("the kept verdicts fit the watch queue after a full replay");
            }
        }
        // The state stays locked until the watch is in the list, so a request
        // is either in the replay above or comes after the mark, never both.
        if options.marks {
            watch
                .sender
                .try_send(REPLAYED_MARK.to_vec())
                .expect("the mark fits the watch queue after a full replay");
        }
        state.watches.push(watch);
        Ok(Box::new(Watch {
            registry: Arc::downgrade(self),
            id,
            receiver,
            reviews: options.review_cap.is_some(),
            words: options.words_cap.is_some(),
            results: options.results,
        }))
    }

    /// The connection under this watch failed. A phone that was sent a request
    /// just before may never have read it, and nothing else would tell the
    /// person that it waits.
    fn watch_lost(self: &Arc<Self>, id: u64) {
        let lost = {
            let Ok(mut state) = lock_or_refuse(&self.state) else {
                return;
            };
            let Some(index) = state.watches.iter().position(|watch| watch.id == id) else {
                return;
            };
            state.watches.remove(index)
        };
        if lost.sent.is_empty() {
            return;
        }
        let registry = Arc::clone(self);
        self.tasks.spawn(async move {
            const READ: &str = "presence alert device lookup";
            // In order with key changes, and with a reconnect: once the phone
            // has a new watch, the request is shown there and needs no alert.
            let key_guard = Arc::clone(&registry.key_gate).lock_owned().await;
            let read = crate::blocking::run_blocking(READ, move || {
                let _key_guard = key_guard;
                let candidate = registry
                    .store
                    .presence_candidates(Some(lost.owner.peer))?
                    .into_iter()
                    .find(|candidate| {
                        candidate.phone && candidate.pairing_id == lost.owner.pairing_id
                    });
                if let Some(candidate) = candidate {
                    registry.alert_after_loss(&lost.owner, candidate, &lost.sent);
                }
                Ok::<_, StoreError>(())
            })
            .await;
            match read {
                Ok(Ok(())) => {}
                Ok(Err(error)) => _ = read_failed(READ, error),
                Err(error) => _ = read_failed(READ, error),
            }
        });
    }

    /// Give the phone its one alert for each of these requests that is still
    /// open and unanswered.
    fn alert_after_loss(
        &self,
        owner: &CurrentPhone,
        candidate: PresenceCandidate,
        sent: &HashSet<String>,
    ) {
        // During a drain the phone could not open a watch to see the request.
        if self.drain.is_draining() {
            return;
        }
        let (opted_in, review_cap) = (candidate.opted_in, candidate.review_cap);
        let binding = DeviceBinding::from(candidate);
        let Ok(mut state) = lock_or_refuse(&self.state) else {
            return;
        };
        let State {
            pending, watches, ..
        } = &mut *state;
        for id in sent {
            let Some(request) = pending.get_mut(id) else {
                continue;
            };
            let shown_elsewhere = watches.iter().any(|watch| {
                watch.owner == *owner && !watch.sender.is_closed() && watch.sent.contains(id)
            });
            let still_wanted = match request.request.purpose() {
                Purpose::Review(_) => review_fits(
                    review_cap,
                    request
                        .notice_bytes(&self.computer, owner, WatchOptions::default())
                        .len(),
                ),
                _ => opted_in,
            };
            if shown_elsewhere
                || !still_wanted
                || request.due().is_some()
                || request.remaining() < LATE_ALERT_MIN_LEFT
            {
                continue;
            }
            let Recipients::AnyDevice(devices) = &mut request.recipients else {
                continue;
            };
            let (Some(device), Some(computer_name), Some(request_ref), Some(alerts)) = (
                devices.iter_mut().find(|device| {
                    device.phone && device.active && !device.alerted && device.binding == binding
                }),
                request.request.computer_name(),
                request.request_ref.as_deref(),
                request.alerts.upgrade(),
            ) else {
                continue;
            };
            device.alerted = true;
            let alert = self.start_confirmation_alert(
                computer_name,
                request.request.fields().expires_at_ms,
                request_ref,
                || owner.peer.fingerprint(),
            );
            alerts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .extend(alert);
        }
    }

    /// While a request for exactly this device is open, a future that resolves
    /// once none is. `None` when none is open now.
    pub(crate) fn device_requests_settled(
        self: &Arc<Self>,
        peer: PublicKey,
        counter: u64,
    ) -> Option<futures_util::future::BoxFuture<'static, ()>> {
        let owner = CurrentPhone {
            peer,
            pairing_id: pairing_id(self.store.incarnation(), counter),
        };
        let request_ended = {
            let state = lock_or_refuse(&self.state).ok()?;
            if !state.device_request_open(&owner) {
                return None;
            }
            Arc::clone(&state.device_request_ended)
        };
        let registry = Arc::clone(self);
        Some(Box::pin(async move {
            loop {
                // Registered before the check, so an end in between still wakes it.
                let ended = request_ended.notified();
                tokio::pin!(ended);
                ended.as_mut().enable();
                let open = lock_or_refuse(&registry.state)
                    .is_ok_and(|state| state.device_request_open(&owner));
                if !open {
                    return;
                }
                ended.await;
            }
        }))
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
        let device = match self.session_device(peer, counter) {
            Ok(device) => device,
            Err(error) => {
                return DispatchOutcome::Internal(format!("presence status device lookup: {error}"))
            }
        };
        let Some(binding) = device
            .and_then(|device| device.candidate)
            .map(DeviceBinding::from)
        else {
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
        let (Some(id), Some(counter)) = (
            params["request_id"].as_str().filter(|id| is_id(id)),
            counter,
        ) else {
            return Refusal::Unknown.dispatch();
        };
        let id = id.to_owned();
        let key_guard = Arc::clone(&self.key_gate).lock_owned().await;
        let registry = Arc::clone(self);
        match crate::blocking::run_blocking("presence answer", move || {
            let _key_guard = key_guard;
            // Read the store before locking the presence state: other
            // confirmations must not wait on this answer's read. The gate
            // keeps the key and the opt-in unchanged until the answer settles.
            let device = registry
                .session_device(peer, counter)
                .map_err(|error| {
                    Refusal::Internal(format!("presence answer device lookup: {error}"))
                })?
                .ok_or(Refusal::Unknown)?;
            let phone = CurrentPhone {
                peer,
                pairing_id: pairing_id(registry.store.incarnation(), counter),
            };
            registry.answer(&phone, counter, &device, &id, &call["params"])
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
        counter: u64,
        device: &PresenceDevice,
        id: &str,
        params: &Value,
    ) -> Result<(), Refusal> {
        let key = device.key.as_ref();
        let mut state = lock_or_refuse(&self.state)
            .map_err(|_| Refusal::Internal("presence state lock is poisoned".into()))?;
        state.prune_ended();
        state.forget_old_answers((self.now_ms)());
        if let Some(end) = state.pending.get(id).and_then(|pending| {
            matches!(pending.request.purpose(), Purpose::Review(_))
                .then(|| pending.due())
                .flatten()
        }) {
            state.finish(id, end, None);
        }
        let Some(pending) = state
            .pending
            .get(id)
            .filter(|pending| match &pending.recipients {
                Recipients::Device(owner) => owner == phone,
                Recipients::AnyDevice(devices) => {
                    // The device was sent this request and has not lost its
                    // key or opted out since. Its watch may be closed: the
                    // signed statement proves who answers which request.
                    device.candidate.as_ref().is_some_and(|candidate| {
                        let opted_in = match pending.request.purpose() {
                            Purpose::Review(_) => candidate.review_cap.is_some(),
                            _ => candidate.opted_in,
                        };
                        opted_in
                            && devices.iter().any(|d| {
                                d.active
                                    && d.binding.owner == *phone
                                    && d.binding.key_fingerprint == candidate.key_fingerprint
                            })
                    })
                }
            })
        else {
            return state
                .ended
                .iter()
                .find(|entry| entry.request_id == id && entry.seen_by.contains(phone))
                .ok_or(Refusal::Unknown)?
                .answer_again(phone, &self.computer, key, params, (self.now_ms)());
        };
        if let Some(end) = pending.due() {
            state.finish(id, end, None);
            return Err(Refusal::ended(end));
        }
        let fingerprint = phone.peer.fingerprint();
        let answer = check_answer(
            params,
            key,
            &pending.binding(&self.computer, phone, &fingerprint),
        )?;
        if let Some(end) = pending.due() {
            state.finish(id, end, None);
            return Err(Refusal::ended(end));
        }
        state.finish(
            id,
            End::Answered(answer.decision),
            Some(Winner {
                owner: phone.clone(),
                signed: answer.signed.as_ref().map(|signed| {
                    results::SignedAnswer::new(
                        counter,
                        signed.key,
                        signed.statement,
                        &signed.signature,
                        (self.now_ms)(),
                    )
                }),
                proof: answer.into_proof(),
            }),
        );
        Ok(())
    }
}

fn audit_event(req: &Request, result: &RequestResult, started: Instant) -> AuditEvent {
    let outcome = match result.reply.outcome {
        PresenceOutcome::Verified => "verified",
        PresenceOutcome::Declined => "declined",
        PresenceOutcome::Unavailable => "unavailable",
    };
    let mut detail = json!({"asked_by": req.fields().asked_by, "reason": result.reply.reason});
    let peer_fingerprint = match req {
        Request::Device(req) | Request::DeviceReview(req) if is_id(&req.device) => {
            req.device.to_ascii_lowercase()
        }
        Request::Device(_) | Request::DeviceReview(_) => String::new(),
        Request::AnyDevice(_) => {
            detail["any_device"] = true.into();
            detail["devices_reached"] = result.devices_reached.into();
            result
                .device
                .map(|peer| peer.fingerprint())
                .unwrap_or_default()
        }
        Request::AnyDeviceReview(_) => result
            .device
            .map(|peer| peer.fingerprint())
            .unwrap_or_default(),
    };
    AuditEvent {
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
    }
}

fn watch_failed(error: impl std::fmt::Display) -> &'static str {
    read_failed("presence watch", error);
    FED_TARGET_UNAVAILABLE
}

fn terminal_reason(end: End) -> &'static str {
    if end == End::Expired {
        "timed_out"
    } else {
        "withdrawn"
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

struct CheckedAnswer<'a> {
    decision: Answer,
    /// Absent for a decline that the device sent without a signature.
    signed: Option<SignedStatement<'a>>,
}

struct SignedStatement<'a> {
    statement: &'a [u8],
    signature: Vec<u8>,
    key: &'a ApprovalKey,
}

impl CheckedAnswer<'_> {
    /// The service gets proof of a yes only.
    fn into_proof(self) -> Option<VerifiedProof> {
        let signed = self.signed.filter(|_| self.decision == Answer::Approve)?;
        Some(VerifiedProof {
            statement: signed.statement.to_vec(),
            signature: signed.signature,
            key_sha256: fingerprint(signed.key.as_bytes()),
        })
    }
}

fn check_answer<'a>(
    params: &'a Value,
    key: Option<&'a ApprovalKey>,
    binding: &Binding<'_>,
) -> Result<CheckedAnswer<'a>, Refusal> {
    let fields = params.as_object().ok_or(Check::Members)?;
    if fields.len() == 2 && fields.contains_key("answer") {
        return match params["answer"].as_str() {
            Some("decline") => Ok(CheckedAnswer {
                decision: Answer::Decline,
                signed: None,
            }),
            Some(_) => Err(Check::Value.into()),
            None => Err(Check::Members.into()),
        };
    }
    if fields.len() != 3 || !(fields.contains_key("statement") && fields.contains_key("signature"))
    {
        return Err(Check::Members.into());
    }
    let statement = params["statement"]
        .as_str()
        .ok_or(Check::Members)?
        .as_bytes();
    let max_encoded_len = if key.is_some_and(|key| key.kind() == KeyKind::Rsa2048) {
        RSA_SIGNATURE_LEN.div_ceil(3) * 4
    } else {
        96
    };
    let signature = params["signature"]
        .as_str()
        .filter(|text| text.len() <= max_encoded_len)
        .and_then(|text| STANDARD.decode(text).ok());
    let decision = presence_statement::verify(statement, signature.as_deref(), key, binding)?;
    Ok(CheckedAnswer {
        decision,
        signed: Some(SignedStatement {
            statement,
            signature: signature.ok_or(Check::Signature)?,
            key: key.ok_or(Check::Signature)?,
        }),
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Unknown,
    Expired,
    AlreadyAnswered,
    Statement(Check),
    /// The answer could not be checked. The device may send it again.
    Internal(String),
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
            Self::Internal(cause) => DispatchOutcome::Internal(cause),
        }
    }
}

struct Watch {
    registry: Weak<PresenceRegistry>,
    id: u64,
    receiver: mpsc::Receiver<Vec<u8>>,
    reviews: bool,
    words: bool,
    results: bool,
}

fn queued_notices(results: bool) -> usize {
    MAX_QUEUED_NOTICES
        + if results {
            results::MAX_KEPT_ANSWERS
        } else {
            0
        }
}

#[async_trait::async_trait]
impl ModuleWatch for Watch {
    fn relay_queue_bytes(&self) -> usize {
        let base = if self.reviews {
            REVIEW_RELAY_QUEUE_BYTES
        } else {
            crate::subscription::RELAY_QUEUE_BYTES
        };
        base + if self.words {
            WORDS_RELAY_QUEUE_BYTES
        } else {
            0
        } + if self.results {
            results::RESULTS_RELAY_QUEUE_BYTES
        } else {
            0
        }
    }

    fn relay_queue_notices(&self) -> usize {
        queued_notices(self.results)
    }

    fn unsubscribe(&mut self) {
        self.receiver.close();
    }

    fn session_lost(&mut self) {
        // The registry forgets a closed watch, and with it what it was sent.
        if let Some(registry) = self.registry.upgrade() {
            registry.watch_lost(self.id);
        }
        self.unsubscribe();
    }

    async fn next(&mut self) -> Option<Vec<u8>> {
        self.receiver.recv().await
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
    mod results {
        include!("presence_result_tests.rs");
    }
}
