//! The peer-session engine (fed-wire §6, §9, §12): everything between an
//! established Noise session and the call/catalog semantics above.
//!
//! One driver task per session owns the stream and the Noise state, and
//! selects across: inbound records, an outbound frame queue, the keepalive
//! timer, the staleness deadline, and the frame-assembly budget. Typed
//! inbound frames surface as [`SessionEvent`]s; the composition layer
//! (fed-module) supplies call/catalog behavior on top. The engine is generic
//! over the stream (I6): tests drive it on duplex pipes.
//!
//! Fail-loud rule: every §12 protocol violation sends a best-effort
//! `bye {code:"fed_protocol_violation"}` and closes; the close reason
//! surfaces in [`SessionEvent::Closed`].

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore},
    time::{sleep_until, Instant},
};

#[cfg(test)]
use crate::transport::{read_outer_record, write_outer_record};
use crate::{
    app_version::AppVersion,
    frame::{
        checked_frame_lengths, encode_frame, CallFrameKind, CallSurface, ConfirmedRange, EffectRef,
        EffectStatusKind, EffectStatusListItem, FedFrame, FedHeader, FrameAssembler,
        FrameEncodeError, FrameError, HelloAnnouncement, HelloRangeError, MAX_CATALOG_BODY_BYTES,
        MAX_CONFIRMED_RANGES, MAX_LIST_EFFECTS,
    },
    share::{SessionKind, SESSION_KIND_SHARE},
    transport::{
        write_preframed_outer_record, NoiseSession, OuterRecordReadState, TransportError,
        MAX_NOISE_MESSAGE, MAX_PLAINTEXT,
    },
};

#[cfg(test)]
mod app_version_tests;
mod hello_exchange;
use hello_exchange::{exchange_hellos, ExchangedHellos, PeerRequirement};
mod link_kem;
pub(crate) use link_kem::LinkKeys;
mod receive_clock;
pub use receive_clock::{AnswerDeadline, ReceiveClock};
use receive_clock::{ReceiveMeter, RECORD_GAP};

/// Inner protocol versions this build speaks (fed-wire §6).
pub const SUPPORTED_VERSIONS: &[u64] = &[1];

/// Who has to be updated when two sides share no protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OlderSide {
    /// This program.
    Us,
    /// The other side.
    Them,
}

impl OlderSide {
    /// The side whose newest version is the lower one. `None` if the lists do
    /// have a version in common, or if one of them is empty.
    pub fn between(ours: &[u64], theirs: &[u64]) -> Option<Self> {
        if ours.iter().any(|version| theirs.contains(version)) {
            return None;
        }
        Some(if ours.iter().max()? < theirs.iter().max()? {
            Self::Us
        } else {
            Self::Them
        })
    }
}

pub const FEATURE_MGMT_V1: &str = "mgmt-v1";
/// Advertised only when the local daemon can place federated claim scopes.
pub const FEATURE_ON_BEHALF_V1: &str = "on-behalf-v1";
pub const FEATURE_CALL_ORIGIN_V1: &str = "call-origin-v1";
pub fn on_behalf_negotiated(ours: &[String], theirs: &[String]) -> bool {
    [ours, theirs].iter().all(|features| {
        [FEATURE_MGMT_V1, FEATURE_ON_BEHALF_V1]
            .iter()
            .all(|required| features.iter().any(|feature| feature == required))
    })
}

fn call_origin_negotiated(ours: &[String], theirs: &[String]) -> bool {
    on_behalf_negotiated(ours, theirs)
        && [ours, theirs].iter().all(|features| {
            features
                .iter()
                .any(|feature| feature == FEATURE_CALL_ORIGIN_V1)
        })
}
pub const FEATURE_EFFECTS_V1: &str = "effects-v1";
pub const FEATURE_EFFECTS_V2: &str = "effects-v2";
pub const FEATURE_SUBSCRIBE_V1: &str = "subscribe-v1";
/// A serving computer accepts `reviews: true` on `callosum.presence_watch`.
/// The watching device does not advertise this feature in return.
pub const FEATURE_PRESENCE_REVIEW_V1: &str = "presence-review-v1";
/// A serving computer accepts `marks: true` on `callosum.presence_watch`.
/// The watching device does not advertise this feature in return.
pub const FEATURE_PRESENCE_MARKS_V1: &str = "presence-marks-v1";
/// A serving computer accepts `words: true` on `callosum.presence_watch`.
/// The watching device does not advertise this feature in return.
pub const FEATURE_PRESENCE_WORDS_V1: &str = "presence-words-v1";
/// A serving computer accepts `results: true` on `callosum.presence_watch`.
/// The watching device does not advertise this feature in return.
pub const FEATURE_PRESENCE_RESULT_V1: &str = "presence-result-v1";
/// Share sessions (fed-wire §3.7). Not in [`SUPPORTED_FEATURES`]: a side lists
/// it only while the share serving startup gates are open.
pub const FEATURE_SHARE_V1: &str = "share-v1";
pub const FEATURE_SHARE_V2: &str = "share-v2";
/// Leaf bridges (fed-wire §3.9). Not in [`SUPPORTED_FEATURES`]: only
/// computers list it, and only in hellos to computers.
pub use crate::bridge::FEATURE_LEAF_BRIDGE_V1;

/// Both hellos must list the feature for either side to open a bridge.
pub fn leaf_bridge_negotiated(ours: &[String], theirs: &[String]) -> bool {
    [ours, theirs]
        .iter()
        .all(|features| features.iter().any(|f| f == FEATURE_LEAF_BRIDGE_V1))
}

/// Share framing is independent of ordinary framed-call negotiation.
pub fn share_v2_negotiated(ours: &[String], theirs: &[String]) -> bool {
    [ours, theirs]
        .iter()
        .all(|features| features.iter().any(|f| f == FEATURE_SHARE_V2))
}
/// Framed management calls (fed-wire §8.1): a `call` may carry `framed: true`
/// and a body of a 4-byte big-endian head length, a JSON head and raw payload
/// bytes. Negotiated only
/// when both hellos list it together with `mgmt-v1`, because only management
/// operations accept payloads.
pub const FEATURE_FRAMED_CALLS_V1: &str = "framed-calls-v1";
/// Both participants must offer management and framed-call semantics.
pub fn framed_calls_negotiated(ours: &[String], theirs: &[String]) -> bool {
    [ours, theirs].iter().all(|features| {
        [FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1]
            .iter()
            .all(|required| features.iter().any(|feature| feature == required))
    })
}
/// Both participants must offer management and subscription semantics.
pub fn subscriptions_negotiated(ours: &[String], theirs: &[String]) -> bool {
    [ours, theirs].iter().all(|features| {
        [FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1]
            .iter()
            .all(|required| features.iter().any(|feature| feature == required))
    })
}
/// Echo requests on keepalives (fed-wire §9), on ordinary sessions only: a
/// side can ask the other to prove that the session still works.
pub const FEATURE_ECHO_V1: &str = "echo-v1";
pub const SUPPORTED_FEATURES: &[&str] = &[
    FEATURE_MGMT_V1,
    FEATURE_EFFECTS_V1,
    FEATURE_EFFECTS_V2,
    FEATURE_SUBSCRIBE_V1,
    FEATURE_FRAMED_CALLS_V1,
    FEATURE_ECHO_V1,
];

/// The recipient peer was tombstoned; the sender remains healthy.
pub const RECIPIENT_TOMBSTONED_BYE: &str = "fed_tombstoned";
/// The sender's own organization membership was hard-fenced; the recipient remains healthy.
pub const SENDER_MEMBERSHIP_FENCED_BYE: &str = "fed_local_membership_fenced";

/// The least wall-clock time a fed-frame gets to finish assembling once its
/// first bytes arrive (fed-wire §9). A large frame gets more; see
/// `assembly_budget`.
pub const ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(60);

/// The sustained rate, in bytes per second, a frame larger than the floor
/// allows must keep arriving at (fed-wire §9).
const ASSEMBLY_MIN_BYTES_PER_SECOND: u64 = 32 * 1024;

/// A frame's assembly budget: `max(60 s, declared_frame_length / 32 KiB/s)`.
/// A fixed 60 s ended a 16 MiB frame on any link slower than about
/// 2.2 Mbit/s as a protocol violation even while it kept arriving. Partial
/// progress already renews the staleness clock, and our body cap bounds the
/// buffer a frame can make us hold.
fn assembly_budget(declared_frame_len: u64) -> Duration {
    let millis = declared_frame_len.saturating_mul(1000) / ASSEMBLY_MIN_BYTES_PER_SECOND;
    ASSEMBLY_TIMEOUT.max(Duration::from_millis(millis))
}

/// What we advertise and what we accepted from the peer, post-negotiation.
#[derive(Debug, Clone)]
pub struct NegotiatedSession {
    pub version: u64,
    /// The peer's advertised cap: OUR send limit (fed-wire §6).
    pub peer_max_body_bytes: u64,
    /// The peer's advertised in-flight cap: our send-side admission bound.
    pub peer_max_in_flight: u64,
    /// The peer's optional serving watch cap; absent means it cannot serve watches.
    pub peer_max_subscriptions: Option<u64>,
    /// The peer's keepalive cadence promise: drives OUR staleness window.
    pub peer_keepalive_interval_ms: u64,
    pub peer_incarnation: String,
    pub peer_ledger_epoch: String,
    pub peer_features: Vec<String>,
    /// The validated peer hello's offers before mutual-negotiation filtering.
    /// Use `peer_features` for negotiated capabilities and these offers for
    /// one-sided announcements.
    pub peer_offered_features: Vec<String>,
    /// Optional fed-wire r5 attempt id advertised by the peer's hello.
    pub peer_connection_attempt_id: Option<String>,
    /// The peer's validated identity fields, including its hub announcement.
    /// Each is a claim to check, never an authority.
    pub peer_announcement: HelloAnnouncement,
    /// The session the peer's hello asked for (fed-wire §6). Only a Noise
    /// initiator may ask for a share session; [`exchange_hello`] refuses a
    /// responder that does.
    pub peer_session_kind: SessionKind,
    /// The `bridge_id` a leaf bridge hello carried (fed-wire §3.9): present
    /// only when the hub computer dialed the bridge on the bridging
    /// computer's request.
    pub peer_bridge_id: Option<String>,
    /// Whether the hellos carried the second key exchange (fed-wire §3.11), so
    /// that everything behind them is under keys that ML-KEM protects as well.
    pub quantum_safe: bool,
    /// The version that the peer's ordinary hello named (fed-wire §6). It is
    /// what the peer says about itself, for display only. `None` for every
    /// other session kind, and when the member was malformed.
    pub peer_app_version: Option<AppVersion>,
}

impl NegotiatedSession {
    /// True only when both ordinary hellos offered remote pairing. The
    /// caller still checks the live verified computer pairing.
    pub fn peer_supports_remote_pairing(&self) -> bool {
        self.peer_session_kind == SessionKind::Ordinary
            && self
                .peer_features
                .iter()
                .any(|feature| feature == crate::remote_pair::FEATURE)
    }

    /// True only when both ordinary hellos offered introductions. Whether the
    /// peer is a paired computer is checked by the runtime.
    pub fn peer_supports_introductions(&self) -> bool {
        self.peer_session_kind == SessionKind::Ordinary
            && self
                .peer_features
                .iter()
                .any(|feature| feature == crate::introduce::FEATURE)
    }

    /// True only when both ordinary hellos also offered the added member.
    pub fn peer_supports_introduction_added(&self) -> bool {
        self.peer_supports_introductions()
            && self
                .peer_features
                .iter()
                .any(|feature| feature == crate::introduce::ADDED_FEATURE)
    }

    /// Computer eligibility is checked by the runtime, not by the hello.
    pub fn peer_supports_approval_key(&self) -> bool {
        self.peer_session_kind == SessionKind::Ordinary
            && self
                .peer_features
                .iter()
                .any(|feature| feature == crate::approval_key::FEATURE)
    }

    pub fn peer_supports_rsa_approval_key(&self) -> bool {
        self.peer_supports_approval_key()
            && self
                .peer_features
                .iter()
                .any(|feature| feature == crate::approval_key::RSA_FEATURE)
    }

    pub fn peer_supports_own_app_key(&self) -> bool {
        self.peer_session_kind == SessionKind::Ordinary
            && self
                .peer_features
                .iter()
                .any(|f| f == crate::approval_key::OWN_APP_FEATURE)
    }

    /// Whether this ordinary computer session negotiated leaf bridges. The
    /// feature is kept in `peer_features` only when both hellos listed it.
    pub fn peer_supports_leaf_bridge(&self) -> bool {
        self.peer_features
            .iter()
            .any(|feature| feature == FEATURE_LEAF_BRIDGE_V1)
    }

    pub fn peer_supports_on_behalf(&self) -> bool {
        self.peer_supports_mgmt()
            && self
                .peer_features
                .iter()
                .any(|feature| feature == FEATURE_ON_BEHALF_V1)
    }
    pub fn peer_supports_call_origin(&self) -> bool {
        self.peer_supports_on_behalf()
            && self
                .peer_features
                .iter()
                .any(|feature| feature == FEATURE_CALL_ORIGIN_V1)
    }
    pub fn peer_supports_subscriptions(&self) -> bool {
        self.peer_supports_mgmt()
            && self
                .peer_features
                .iter()
                .any(|feature| feature == FEATURE_SUBSCRIBE_V1)
    }
    /// Whether framed calls were negotiated on this session. The feature is
    /// kept in `peer_features` only when both hellos listed it and `mgmt-v1`.
    pub fn peer_supports_framed_calls(&self) -> bool {
        self.peer_supports_mgmt()
            && self
                .peer_features
                .iter()
                .any(|feature| feature == FEATURE_FRAMED_CALLS_V1)
    }
    /// Whether echo requests work on this session: both hellos listed the
    /// feature, and it is an ordinary session.
    pub fn peer_supports_echo(&self) -> bool {
        self.peer_session_kind == SessionKind::Ordinary
            && self
                .peer_features
                .iter()
                .any(|feature| feature == FEATURE_ECHO_V1)
    }
    pub fn peer_supports_mgmt(&self) -> bool {
        self.peer_features
            .iter()
            .any(|feature| feature == FEATURE_MGMT_V1)
    }

    pub fn peer_supports_effects(&self) -> bool {
        self.peer_features
            .iter()
            .any(|feature| feature == FEATURE_EFFECTS_V1)
    }

    pub fn peer_supports_effects_v2(&self) -> bool {
        self.peer_supports_effects()
            && self
                .peer_features
                .iter()
                .any(|feature| feature == FEATURE_EFFECTS_V2)
    }
}

/// Build a share hello (fed-wire §6): an ordinary hello plus
/// `session_kind: "share"`. It never carries `connection_attempt_id`; the
/// receiver refuses one, because share sessions are never arbitrated.
pub fn encode_share_hello(params: &HelloParams, announce: &HelloAnnouncement) -> Vec<u8> {
    assert!(
        params.connection_attempt_id.is_none(),
        "a share hello must not carry connection_attempt_id"
    );
    let mut hello: serde_json::Value =
        serde_json::from_slice(&encode_hello(params, announce)).expect("our hello is JSON");
    hello["session_kind"] = serde_json::Value::String(SESSION_KIND_SHARE.to_string());
    remove_app_version(&mut hello);
    let members = hello.as_object_mut().expect("our hello is an object");
    members.remove("hub_detached");
    members.remove("lets_you_add");
    serde_json::to_vec(&hello).expect("hello serialization cannot fail")
}

/// Build a leaf bridge hello (fed-wire §3.9): an ordinary hello plus
/// `session_kind: "leaf_bridge"`, and `bridge_id` when the hub computer dials
/// on the bridging computer's request. Like a share hello it never carries
/// `connection_attempt_id`, and it announces no identity fields, because the
/// receiver never reads them from a bridge hello.
pub fn encode_leaf_bridge_hello(params: &HelloParams, bridge_id: Option<&str>) -> Vec<u8> {
    assert!(
        params.connection_attempt_id.is_none(),
        "a leaf bridge hello must not carry connection_attempt_id"
    );
    let mut hello: serde_json::Value =
        serde_json::from_slice(&encode_hello(params, &HelloAnnouncement::default()))
            .expect("our hello is JSON");
    hello["session_kind"] =
        serde_json::Value::String(crate::bridge::SESSION_KIND_LEAF_BRIDGE.to_string());
    remove_app_version(&mut hello);
    if let Some(bridge_id) = bridge_id {
        assert!(
            crate::bridge::valid_bridge_id(bridge_id),
            "bridge_id must be 32 lowercase hex characters"
        );
        hello["bridge_id"] = serde_json::Value::String(bridge_id.to_string());
    }
    serde_json::to_vec(&hello).expect("hello serialization cannot fail")
}

/// Only an ordinary hello names the app's version (fed-wire §6).
fn remove_app_version(hello: &mut serde_json::Value) {
    if let Some(members) = hello.as_object_mut() {
        members.remove("app_version");
    }
}

/// Our side's hello parameters (profile + store facts).
#[derive(Debug, Clone)]
pub struct HelloParams {
    pub max_body_bytes: u64,
    pub max_in_flight: u64,
    pub max_subscriptions: u64,
    pub keepalive_interval_ms: u64,
    pub incarnation: String,
    pub ledger_epoch: String,
    pub device_name: String,
    pub features: Vec<String>,
    pub connection_attempt_id: Option<String>,
    /// Whether this side takes part in the second key exchange (fed-wire
    /// §3.11). Off, it behaves as a version that doesn't know it: it offers
    /// nothing when it accepts and ignores an offer when it dials.
    pub quantum_safe_link: bool,
    /// The version of this phone or app. A computer sends none. Only an
    /// ordinary hello carries it, whatever stands here.
    pub app_version: Option<AppVersion>,
}

/// Build our hello header: the negotiation parameters plus any identity
/// fields we announce. Absent fields are omitted, not sent as null.
pub fn encode_hello(params: &HelloParams, announce: &HelloAnnouncement) -> Vec<u8> {
    params.encode_with(announce, true)
}

impl HelloParams {
    fn encode_with(&self, announce: &HelloAnnouncement, serves_subscriptions: bool) -> Vec<u8> {
        assert!(
            !self.ledger_epoch.is_empty(),
            "ledger_epoch must not be empty"
        );
        // serde_json object construction preserves single-key semantics; the
        // strict parser is for INBOUND documents.
        let mut hello = serde_json::json!({
            "type": "hello",
            "versions": SUPPORTED_VERSIONS,
            "features": self.features,
            "max_body_bytes": self.max_body_bytes,
            "max_in_flight": self.max_in_flight,
            "keepalive_interval_ms": self.keepalive_interval_ms,
            "incarnation": self.incarnation,
            "ledger_epoch": self.ledger_epoch,
            "device_name": truncated_device_name(&self.device_name),
        });
        if let Some(attempt_id) = &self.connection_attempt_id {
            hello["connection_attempt_id"] = serde_json::Value::String(attempt_id.clone());
        }
        if serves_subscriptions
            && self
                .features
                .iter()
                .any(|feature| feature == FEATURE_SUBSCRIBE_V1)
        {
            assert!(
                (crate::profile::MIN_MAX_SUBSCRIPTIONS..=crate::profile::MAX_MAX_SUBSCRIPTIONS)
                    .contains(&self.max_subscriptions),
                "max_subscriptions out of the hello range"
            );
            hello["max_subscriptions"] = self.max_subscriptions.into();
        }
        if let Some(machine_id) = &announce.machine_id {
            hello["machine_id"] = serde_json::Value::String(machine_id.clone());
        }
        if let Some(record) = &announce.key_record {
            hello["key_record"] = record.to_wire();
        }
        if let Some(seen) = &announce.key_record_seen {
            hello["key_record_seen"] = seen.to_wire();
        }
        if announce.hub_detached {
            // Older peers ignore the top-level marker and must see no choice.
            hello["hub_detached"] = true.into();
        } else if let Some(hub) = &announce.hub {
            hello["hub"] = hub.to_wire();
        }
        if let Some(classes) = announce.lets_you_add {
            hello["lets_you_add"] = serde_json::json!(classes.classes());
        }
        if let Some(app_version) = &self.app_version {
            hello["app_version"] = app_version.to_wire();
        }
        serde_json::to_vec(&hello).expect("hello serialization cannot fail")
    }
}

/// The device name as the hello carries it: cut to the 256 bytes a receiver
/// accepts (fed-wire §6), on a character boundary. The name is the host name,
/// which the OS may report longer than that, and a longer one would get every
/// hello refused with `fed_limits_unsupported`.
fn truncated_device_name(name: &str) -> &str {
    let mut end = name.len().min(crate::frame::MAX_HELLO_DEVICE_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// A typed frame the composition layer sends through [`SessionHandle`].
#[derive(Debug)]
pub struct OutboundFrame {
    /// Complete header JSON bytes (the caller builds them with serde_json).
    pub header_json: Vec<u8>,
    pub body: Vec<u8>,
}

/// Process-wide byte credits for catalog bodies retained by session drivers.
///
/// Each driver also allows one in-flight catalog per session. That is the
/// per-peer limit of fed-wire §10 because the runtime runs at most one
/// session per peer at a time; a design that ran two sessions with the same
/// peer at once would have to share that slot between them. Cloning this pool
/// across drivers applies the byte limit without sharing per-session state.
#[derive(Clone, Debug)]
pub struct CatalogCreditPool {
    available_bytes: Arc<Semaphore>,
}

impl CatalogCreditPool {
    /// Build a pool that can always admit at least one maximum-legal catalog.
    pub fn new(byte_limit: usize) -> Self {
        assert!(byte_limit >= MAX_CATALOG_BODY_BYTES as usize);
        assert!(byte_limit <= Semaphore::MAX_PERMITS);
        Self {
            available_bytes: Arc::new(Semaphore::new(byte_limit)),
        }
    }

    async fn acquire(&self, peer_slot: &Arc<Semaphore>, body_len: usize) -> CatalogCredit {
        CatalogCreditReacquirer {
            peer_slot: Arc::clone(peer_slot),
            available_bytes: Arc::clone(&self.available_bytes),
        }
        .acquire(body_len)
        .await
    }
}

impl Default for CatalogCreditPool {
    fn default() -> Self {
        // Direct driver users historically had no process-wide policy. Keep the
        // convenience constructor effectively unbounded while production injects
        // its documented daemon budget.
        Self::new(Semaphore::MAX_PERMITS)
    }
}

/// The semaphores needed to restore a released catalog credit.
///
/// Startup recovery may hand a catalog body from the transport credit to its
/// separately bounded startup queue. The queue keeps this handle so it can
/// restore the same per-session and process-wide bounds before parsing.
#[derive(Clone, Debug)]
pub struct CatalogCreditReacquirer {
    peer_slot: Arc<Semaphore>,
    available_bytes: Arc<Semaphore>,
}

impl CatalogCreditReacquirer {
    /// Acquire the per-peer slot and process-wide byte permits for one body.
    pub async fn acquire(&self, body_len: usize) -> CatalogCredit {
        let peer = Arc::clone(&self.peer_slot)
            .acquire_owned()
            .await
            .expect("catalog peer-slot semaphore is never closed");
        let body_len = u32::try_from(body_len).expect("catalog body cap fits semaphore permits");
        let process = Arc::clone(&self.available_bytes)
            .acquire_many_owned(body_len)
            .await
            .expect("catalog byte semaphore is never closed");
        CatalogCredit {
            reacquirer: self.clone(),
            permits: Some(CatalogCreditPermits {
                _peer: peer,
                _process: process,
            }),
        }
    }
}

#[derive(Debug)]
struct CatalogCreditPermits {
    _peer: OwnedSemaphorePermit,
    _process: OwnedSemaphorePermit,
}

/// Credit retained with an assembled catalog event until validation completes.
#[derive(Debug)]
pub struct CatalogCredit {
    reacquirer: CatalogCreditReacquirer,
    permits: Option<CatalogCreditPermits>,
}

impl CatalogCredit {
    /// Hand the body to an already-charged startup queue.
    ///
    /// The reacquisition handle remains attached to the event, but both permits
    /// are released so the duplex pump can continue recovery traffic.
    pub fn release_for_startup_buffer(&mut self) {
        let released = self.permits.take();
        debug_assert!(released.is_some(), "catalog credit released more than once");
    }

    /// Return a handle when this event needs its credit restored before parsing.
    pub fn reacquirer_if_released(&self) -> Option<CatalogCreditReacquirer> {
        self.permits.is_none().then(|| self.reacquirer.clone())
    }

    /// Whether both the per-peer and process-wide permits are currently held.
    pub fn is_held(&self) -> bool {
        self.permits.is_some()
    }
}

/// Inbound events surfaced to the composition layer.
#[derive(Debug)]
pub enum SessionEvent {
    /// A complete, schema-valid non-catalog, non-share-call fed-frame (never `hello`, never a
    /// bodyless `keepalive` — the engine consumes those).
    Frame(FedFrame),
    /// Share body reservation follows the call even after its session is replaced.
    ShareFrame {
        frame: FedFrame,
        ownership: ShareBodyOwnership,
    },
    /// A complete catalog carrying both its per-peer and process byte credits.
    CatalogFrame {
        frame: FedFrame,
        credit: CatalogCredit,
    },
    /// A consumed keepalive carried settlement confirmations for the runtime.
    Keepalive {
        confirmed_watermark: Option<EffectRef>,
        confirmed_effects: Option<Vec<ConfirmedRange>>,
    },
    /// The send counter or initiator session age calls for rotation; the session remains open.
    RekeyDue { triggered_at: Instant },
    /// The peer's first frame after `hello` on an ordinary session was a
    /// well-formed `session_assertion` (fed-wire §3.6.1); `assertion` holds its
    /// decoded bytes. At most one per session. Any other assertion is dropped
    /// by the driver and never surfaces.
    SessionAssertion { assertion: Vec<u8> },
    /// The same first frame in its Android form, with the decoded DER
    /// signature. At most one of the two kinds surfaces per session.
    AndroidSessionSignature { signature: Vec<u8> },
    /// The session closed. Terminal: no further events follow.
    Closed(CloseReason),
}

/// Proof that a share body passed declaration-time admission. Only framed bodies
/// reserve memory; the permit covers raw and canonical copies until the call ends.
#[derive(Debug)]
pub enum ShareBodyOwnership {
    Unframed,
    Framed(tokio::sync::OwnedSemaphorePermit),
}

enum BodyCredit {
    Catalog(CatalogCredit),
    Share(ShareBodyOwnership),
}

/// Why a session ended (fed-wire §9/§12 vocabulary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// Peer sent `bye` with this code.
    PeerBye { code: String },
    /// We detected staleness (no authenticated traffic within the window).
    Stale,
    /// Our full event queue prevented reads; peer silence was not adjudicated.
    LocalOverload { queue: &'static str },
    /// Peer committed a protocol violation and we closed. The `bye` with
    /// `fed_protocol_violation` is best-effort (fed-wire §12): it is not sent
    /// when one of our frames is already part-way onto the wire.
    Violation { what: String },
    /// Transport reported an orderly WebSocket close.
    TransportClosed { code: Option<u16> },
    /// Transport failed (TCP loss, decrypt failure, nonce exhaustion).
    Transport { what: String },
    /// We closed for a local reason and wrote `bye` with this code: the
    /// composition layer asked for it, the last handle was dropped, or the
    /// driver itself had to stop.
    LocalBye { code: String },
    /// We closed for a local reason but no `bye` reached the peer: the session
    /// was fenced, which stops every write at once, or writing the `bye` (or
    /// the frame ahead of it) failed. `code` is the bye we meant to send.
    LocalClose { code: String },
}

/// Commands the composition layer sends into the driver.
#[derive(Debug)]
pub enum SessionCommand {
    Send(OutboundFrame),
    /// Send a frame and report when its last byte has been written.
    SendTracked {
        frame: OutboundFrame,
        written: Option<oneshot::Sender<()>>,
    },
    SetWatermark(EffectRef),
    SetPriorWatermarks(Vec<EffectRef>),
    /// Graceful close: send `bye {code}` before shutdown unless the peer's
    /// current staleness deadline expires while the write is blocked.
    Bye {
        code: String,
    },
    /// Close as [`Self::Bye`] with `fed_shutdown` does, and tell the peer that
    /// this side expects to be back within a minute.
    ByeRestarting,
    /// Close for a protocol violation detected after frame decoding.
    ProtocolViolation {
        what: String,
    },
}

/// Sender half handed to the composition layer.
struct SessionFence {
    fenced: AtomicBool,
    /// The owner found the peer silent, so the close reports staleness.
    stale: AtomicBool,
    /// The peer's `bye` said that it is restarting.
    peer_restarting: AtomicBool,
    changed: Notify,
}

impl SessionFence {
    fn new() -> Self {
        Self {
            fenced: AtomicBool::new(false),
            stale: AtomicBool::new(false),
            peer_restarting: AtomicBool::new(false),
            changed: Notify::new(),
        }
    }

    fn fence(&self) {
        if !self.fenced.swap(true, Ordering::AcqRel) {
            self.changed.notify_waiters();
        }
    }

    fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
    }

    fn close_reason(&self) -> CloseReason {
        if self.stale.load(Ordering::Acquire) {
            CloseReason::Stale
        } else {
            CloseReason::LocalClose {
                code: "fed_admission_fenced".into(),
            }
        }
    }

    async fn cancelled(&self) {
        loop {
            let notified = self.changed.notified();
            if self.is_fenced() {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Clone)]
pub struct SessionHandle {
    peer_max_body_bytes: u64,
    call_origin_v1: bool,
    echo_v1: bool,
    tx: mpsc::Sender<SessionCommand>,
    notices: mpsc::Sender<QueuedNotice>,
    echoes: mpsc::Sender<EchoRequest>,
    receive_clock: ReceiveClock,
    fence: Arc<SessionFence>,
    _lifetime: Arc<HandleLifetime>,
}

// Signal last-handle shutdown independently of command queue capacity. A
// blocked outbound frame may prevent the pump from receiving another command.
struct HandleLifetime {
    shutdown: Arc<Notify>,
}

impl Drop for HandleLifetime {
    fn drop(&mut self) {
        self.shutdown.notify_one();
    }
}

impl SessionHandle {
    /// Whether this session negotiated the `origin` call header.
    pub fn peer_supports_call_origin(&self) -> bool {
        self.call_origin_v1
    }

    /// Wait for one command-queue slot. Every way of queueing a command goes
    /// through here, so a slot reserved ahead of its frame gets exactly the
    /// fence and closed checks a direct send gets.
    async fn reserve_slot(&self) -> Result<mpsc::Permit<'_, SessionCommand>, SessionClosed> {
        if self.fence.is_fenced() {
            return Err(SessionClosed);
        }
        let permit = self.tx.reserve().await.map_err(|_| SessionClosed)?;
        if self.fence.is_fenced() {
            return Err(SessionClosed);
        }
        Ok(permit)
    }

    async fn enqueue(&self, command: SessionCommand) -> Result<(), SessionClosed> {
        self.reserve_slot().await?.send(command);
        Ok(())
    }

    /// Queue a frame after checking the peer's body cap and the fixed header cap.
    /// Fails before admission if oversized, closed, or synchronously fenced.
    pub async fn send(&self, frame: OutboundFrame) -> Result<(), SessionSendError> {
        self.check_frame(&frame)?;
        self.enqueue(SessionCommand::Send(frame))
            .await
            .map_err(|_| SessionSendError::Closed)
    }

    /// Queue a frame as [`send`](Self::send) does. The receiver resolves when
    /// the whole frame has been written, and fails if the session ends before.
    ///
    /// A frame can wait a long time behind others in the queue. A caller that
    /// limits its wait for an answer uses this to start counting only when the
    /// peer can have read the question.
    pub async fn send_tracked(
        &self,
        frame: OutboundFrame,
    ) -> Result<oneshot::Receiver<()>, SessionSendError> {
        self.check_frame(&frame)?;
        let (written, receipt) = oneshot::channel();
        self.enqueue(SessionCommand::SendTracked {
            frame,
            written: Some(written),
        })
        .await
        .map_err(|_| SessionSendError::Closed)?;
        Ok(receipt)
    }

    /// Reserve one command-queue slot for a frame the caller keeps until the
    /// slot is free.
    ///
    /// [`send`](Self::send) takes the frame by value, so a caller that may give
    /// up the wait (to follow a replacement session, for example) loses the
    /// frame with the dropped future and has to copy it before every attempt.
    /// Waiting on this permit instead leaves the frame with the caller;
    /// [`SessionSendPermit::send`] then queues it without waiting. Dropping the
    /// permit frees the slot.
    pub async fn reserve_send(&self) -> Result<SessionSendPermit<'_>, SessionClosed> {
        Ok(SessionSendPermit {
            handle: self,
            slot: self.reserve_slot().await?,
        })
    }

    /// The size checks [`send`](Self::send) applies before it waits for a
    /// queue slot. A caller using [`reserve_send`](Self::reserve_send) calls
    /// this before reserving, so an oversized frame is refused at once instead
    /// of after a wait; [`SessionSendPermit::send`] checks the frame again
    /// before queueing it.
    pub fn check_frame(&self, frame: &OutboundFrame) -> Result<(), SessionSendError> {
        if frame.body.len() as u64 > self.peer_max_body_bytes {
            return Err(SessionSendError::BodyTooLarge {
                actual: frame.body.len(),
                limit: self.peer_max_body_bytes,
            });
        }
        if frame.header_json.len() > crate::frame::MAX_HEADER_LEN {
            return Err(SessionSendError::HeaderTooLarge {
                actual: frame.header_json.len(),
                limit: crate::frame::MAX_HEADER_LEN,
            });
        }
        checked_frame_lengths(frame.header_json.len(), frame.body.len())
            .map_err(SessionSendError::WireLength)?;
        Ok(())
    }

    /// Create the notice producer for one subscription. Keep and clone this
    /// producer for the lifetime of the id; all clones share its ended flag.
    /// All subscriptions compete for the same eight session-wide queue slots.
    pub fn notice_lane(&self, id: u64) -> SubscriptionNoticeLane {
        SubscriptionNoticeLane {
            session: self.clone(),
            id,
            ended: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Wait for a real slot in the shared notice lane, without building or
    /// queueing a frame. The producer must still try to reserve before sending.
    pub async fn wait_notice_capacity(&self) -> Result<(), SessionClosed> {
        self.notices
            .reserve()
            .await
            .map(drop)
            .map_err(|_| SessionClosed)
    }

    /// Set the settled prefix that keepalives confirm. Within one incarnation
    /// the driver keeps the highest one, because two settlements can publish
    /// theirs in the wrong order.
    pub async fn set_watermark(&self, watermark: EffectRef) -> Result<(), SessionClosed> {
        self.enqueue(SessionCommand::SetWatermark(watermark)).await
    }

    /// Queue the final settlement prefixes of earlier origin incarnations.
    /// The driver sends each once, alternating with the current prefix.
    pub async fn set_prior_watermarks(
        &self,
        watermarks: Vec<EffectRef>,
    ) -> Result<(), SessionClosed> {
        self.enqueue(SessionCommand::SetPriorWatermarks(watermarks))
            .await
    }

    /// Request a graceful bye + close.
    pub async fn bye(&self, code: &str) -> Result<(), SessionClosed> {
        self.enqueue(SessionCommand::Bye {
            code: code.to_string(),
        })
        .await
    }

    /// Close as [`Self::bye`] with `fed_shutdown` does, and add that this side
    /// is restarting: it expects to be back within a minute (fed-wire §9).
    pub async fn bye_restarting(&self) -> Result<(), SessionClosed> {
        self.enqueue(SessionCommand::ByeRestarting).await
    }

    /// Whether the peer closed this session with a `bye` that said it is
    /// restarting. Settled once [`SessionEvent::Closed`] has arrived. The close
    /// reason is the same as without the announcement, because the session
    /// itself ends in the same way.
    pub fn peer_restarting(&self) -> bool {
        self.fence.peer_restarting.load(Ordering::Acquire)
    }

    /// Request the driver's protocol-violation bye and close.
    pub async fn protocol_violation(&self, what: String) -> Result<(), SessionClosed> {
        self.enqueue(SessionCommand::ProtocolViolation { what })
            .await
    }

    /// True once the session has stopped accepting commands. The driver may
    /// still be flushing outbound frames or delivering events during close.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Synchronously revoke this handle and stop its driver before more bytes can be written.
    pub fn fence(&self) {
        self.fence.fence();
    }

    /// End the session at once, as if the driver itself had found the peer
    /// silent past its staleness window: no `bye`, and the owner reads
    /// [`CloseReason::Stale`].
    pub fn close_stale(&self) {
        self.fence.stale.store(true, Ordering::Release);
        self.fence.fence();
    }

    /// How long the frames of this session have kept answers waiting; an
    /// [`AnswerDeadline`] needs it.
    pub fn receive_clock(&self) -> &ReceiveClock {
        &self.receive_clock
    }

    /// Ask the peer to prove that this session still works (fed-wire §9).
    ///
    /// Sends a fresh random value ahead of queued frames and waits for the
    /// peer to send it back. Frames that arrived earlier can't be mistaken for
    /// the answer, however long they waited in a buffer.
    ///
    /// `quiet` is the time allowed for the answer. The peer can't answer from
    /// the middle of a frame, so while an inbound frame that needs more than
    /// one record is incomplete, its next record has 5 seconds instead, and
    /// `quiet` starts again after its last one. `quiet` also starts again when
    /// an outbound frame ahead of the request makes progress, because the
    /// request hasn't reached the peer yet.
    ///
    /// `limit` bounds the whole wait. If a record of such an inbound frame came
    /// in the last 5 seconds before the limit, the result is `Ok`: bytes that
    /// still arrive so long after the question come from the network and not
    /// from a buffer, so the session works. That holds only if `limit` is
    /// clearly longer than those 5 seconds. Outbound progress is no such proof,
    /// because the system's send buffer takes the bytes.
    ///
    /// A new request replaces one that is still open on the same session.
    pub async fn echo(&self, quiet: Duration, limit: Duration) -> Result<(), EchoError> {
        if !self.echo_v1 {
            return Err(EchoError::Unsupported);
        }
        let start = Instant::now();
        let give_up = start + limit;
        let mut asked_at = start;
        let mut clock = self.receive_clock.clone();
        let progress = Arc::new(Notify::new());
        let (answered, answer) = oneshot::channel();
        let request = EchoRequest {
            answered,
            progress: Arc::clone(&progress),
        };
        let exchange = async {
            self.echoes
                .send(request)
                .await
                .map_err(|_| EchoError::Closed)?;
            answer.await.unwrap_or(Err(EchoError::Closed))
        };
        tokio::pin!(exchange);
        loop {
            let inbound = clock.now();
            let mut answer_by = asked_at + quiet;
            if let Some(heard) = inbound.last_record {
                let next = if inbound.in_frame { RECORD_GAP } else { quiet };
                answer_by = answer_by.max(heard + next);
            }
            let until = answer_by.min(give_up);
            let now = Instant::now();
            if now >= until {
                let arriving = now >= give_up
                    && inbound
                        .last_record
                        .is_some_and(|heard| heard > start && now - heard <= RECORD_GAP);
                return if arriving {
                    Ok(())
                } else {
                    Err(EchoError::Unanswered)
                };
            }
            // A record that arrives meanwhile doesn't end this turn; the next
            // one takes it into account.
            tokio::select! {
                biased;
                result = &mut exchange => return result,
                () = progress.notified() => asked_at = Instant::now(),
                () = clock.sooner() => {}
                () = sleep_until(until) => {}
            }
        }
    }
}

/// Why [`SessionHandle::echo`] got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoError {
    /// The session did not negotiate `echo-v1`.
    Unsupported,
    /// The peer did not answer in time.
    Unanswered,
    /// A newer request on the same session took this one's place.
    Replaced,
    /// The session ended first.
    Closed,
}

impl std::fmt::Display for EchoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "peer does not answer echo requests",
            Self::Unanswered => "peer did not answer the echo request in time",
            Self::Replaced => "a newer echo request replaced this one",
            Self::Closed => "session closed",
        })
    }
}

impl std::error::Error for EchoError {}

/// A caller of [`SessionHandle::echo`] waiting in the driver.
struct EchoRequest {
    answered: oneshot::Sender<Result<(), EchoError>>,
    /// Signalled when the frame ahead of the request, or the request itself,
    /// makes progress on its way out.
    progress: Arc<Notify>,
}

/// The one echo request this side has open.
struct OpenEcho {
    value: String,
    request: EchoRequest,
    /// A keepalive carrying `value` has been prepared for writing.
    prepared: bool,
    /// That keepalive has been written.
    written: bool,
}

/// A command-queue slot reserved by [`SessionHandle::reserve_send`].
pub struct SessionSendPermit<'a> {
    handle: &'a SessionHandle,
    slot: mpsc::Permit<'a, SessionCommand>,
}

impl SessionSendPermit<'_> {
    /// Queue `frame` in the reserved slot, after the same size checks as
    /// [`SessionHandle::send`].
    ///
    /// The permit may have been held across awaits after it was reserved, so
    /// the session is checked again here: a fence raised since then must stop
    /// this frame, and a frame queued after the driver stopped would be dropped
    /// unsent while the caller was told it was queued.
    pub fn send(self, frame: OutboundFrame) -> Result<(), SessionSendError> {
        self.handle.check_frame(&frame)?;
        if self.handle.fence.is_fenced() || self.handle.tx.is_closed() {
            return Err(SessionSendError::Closed);
        }
        self.slot.send(SessionCommand::Send(frame));
        Ok(())
    }
}

/// Error: the session driver is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionClosed;

impl std::fmt::Display for SessionClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("session closed")
    }
}

impl std::error::Error for SessionClosed {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionSendError {
    Closed,
    WireLength(FrameEncodeError),
    BodyTooLarge { actual: usize, limit: u64 },
    HeaderTooLarge { actual: usize, limit: usize },
}

impl std::fmt::Display for SessionSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => SessionClosed.fmt(f),
            Self::WireLength(e) => e.fmt(f),
            Self::BodyTooLarge { actual, limit } => {
                write!(f, "outbound body has {actual} bytes (peer cap {limit})")
            }
            Self::HeaderTooLarge { actual, limit } => {
                write!(f, "outbound header has {actual} bytes (cap {limit})")
            }
        }
    }
}
impl std::error::Error for SessionSendError {}

/// The `notice` header for subscription `id`. Formatted directly so the
/// notice path has no encode error to handle (the id was validated when the
/// subscription opened). A test pins it to `frame::subscription_header`.
fn notice_header(id: u64) -> Vec<u8> {
    format!(r#"{{"type":"notice","id":{id}}}"#).into_bytes()
}

/// A subscription's access to the session's low-priority notice queue.
#[derive(Clone)]
pub struct SubscriptionNoticeLane {
    session: SessionHandle,
    id: u64,
    ended: Arc<AtomicBool>,
}

impl SubscriptionNoticeLane {
    /// Try once, without awaiting a queue slot. On failure the body is returned
    /// for the relay to retain. The receipt resolves only after the whole frame
    /// is written and flushed; cancellation means it was discarded or closed.
    /// For a completed/module-error end, await all receipts before sending end.
    pub fn try_send(&self, body: Vec<u8>) -> Result<oneshot::Receiver<()>, NoticeSendError> {
        if self.ended.load(Ordering::Acquire) {
            return Err(NoticeSendError::Ended(body));
        }
        let frame = OutboundFrame {
            header_json: notice_header(self.id),
            body,
        };
        if let Err(error) = self.session.check_frame(&frame) {
            return Err(NoticeSendError::Send {
                error,
                body: frame.body,
            });
        }
        if self.session.fence.is_fenced() {
            return Err(NoticeSendError::Send {
                error: SessionSendError::Closed,
                body: frame.body,
            });
        }
        let permit = match self.session.notices.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(NoticeSendError::Full(frame.body))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(NoticeSendError::Send {
                    error: SessionSendError::Closed,
                    body: frame.body,
                })
            }
        };
        let (written, receipt) = oneshot::channel();
        permit.send(QueuedNotice {
            frame,
            ended: Arc::clone(&self.ended),
            written,
        });
        Ok(receipt)
    }

    /// Mark this id ended before enqueueing a non-draining end on the main
    /// path. The driver discards queued notices; an already-started frame may
    /// finish before that end. Future sends through any clone are refused.
    pub fn discard(&self) {
        self.ended.store(true, Ordering::Release);
    }
}

#[derive(Debug)]
pub enum NoticeSendError {
    Full(Vec<u8>),
    Ended(Vec<u8>),
    Send {
        error: SessionSendError,
        body: Vec<u8>,
    },
}

impl std::fmt::Display for NoticeSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full(_) => f.write_str("session notice lane full"),
            Self::Ended(_) => f.write_str("subscription ended"),
            Self::Send { error, .. } => error.fmt(f),
        }
    }
}
impl std::error::Error for NoticeSendError {}

struct QueuedNotice {
    frame: OutboundFrame,
    ended: Arc<AtomicBool>,
    written: oneshot::Sender<()>,
}

/// Wall-clock budget for the whole hello exchange: sending ours and reading
/// theirs.
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// Hello exchange (fed-wire §6): send ours, read exactly one inbound frame
/// which MUST be a range-valid hello, negotiate. The accepting side sends
/// first; the dialing side sends its own once it has read that one.
///
/// Returns the negotiated parameters; on any failure the caller drops the
/// session (pre-negotiation failures are close-worthy by definition).
pub async fn exchange_hello<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
) -> Result<NegotiatedSession, HelloError> {
    exchange_hello_announcing(stream, noise, ours, &HelloAnnouncement::default()).await
}

/// [`exchange_hello`], also announcing this side's r6.5 identity fields.
pub async fn exchange_hello_announcing<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    announce: &HelloAnnouncement,
) -> Result<NegotiatedSession, HelloError> {
    exchange_hello_announcing_checked(stream, noise, ours, announce, std::future::ready(Ok(None)))
        .await
}

/// A check around a single poll of the stream, until its first accepted hello byte.
/// Return `None` without polling the stream if the prepared hello is stale.
pub type HelloWriteFence =
    Box<dyn Fn(&mut dyn FnMut() -> HelloWritePoll) -> Option<HelloWritePoll> + Send>;

type HelloWritePoll = std::task::Poll<std::io::Result<usize>>;

/// Exchange an ordinary hello, running `before_send` just before encrypting
/// ours (after reading the responder hello on the dialing side). A returned
/// fence guards the stream until the first byte is accepted. A stale hello
/// closes silently; no refusal may be sent using its advanced send counter.
pub async fn exchange_hello_announcing_checked<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    announce: &HelloAnnouncement,
    before_send: impl std::future::Future<Output = Result<Option<HelloWriteFence>, HelloError>>,
) -> Result<NegotiatedSession, HelloError> {
    exchange_encoded_hello(
        stream,
        noise,
        ours,
        encode_hello(ours, announce),
        PeerRequirement::Ordinary,
        before_send,
    )
    .await
}

/// Exchange an ordinary hello as a dial-only peer. Advertising `subscribe-v1`
/// requests the ability to open watches and never advertises a local serving cap.
/// If subscriptions are negotiated, a peer without a valid serving cap is refused.
/// The caller should use [`send_hello_refusal_bye`] on failure before closing.
pub async fn exchange_leaf_hello<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
) -> Result<NegotiatedSession, HelloError> {
    let hello = ours.encode_with(&HelloAnnouncement::default(), false);
    exchange_encoded_hello(
        stream,
        noise,
        ours,
        hello,
        PeerRequirement::SubscriptionCap,
        std::future::ready(Ok(None)),
    )
    .await
}

/// The hello exchange of the computer that dials a leaf bridge (fed-wire
/// §3.9): it sends [`encode_leaf_bridge_hello`] and reads the other side's
/// ordinary hello under the same rules and deadline as any hello.
pub async fn exchange_leaf_bridge_hello<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    bridge_id: Option<&str>,
) -> Result<NegotiatedSession, HelloError> {
    exchange_encoded_hello(
        stream,
        noise,
        ours,
        encode_leaf_bridge_hello(ours, bridge_id),
        PeerRequirement::LeafBridge,
        std::future::ready(Ok(None)),
    )
    .await
}

/// Dial a share session (fed-wire §3.7) with [`encode_share_hello`], under the
/// same rules and deadline as any hello.
///
/// The computer's hello says whether it serves share sessions, and it arrives
/// before ours leaves. If it doesn't list `share-v1`, this fails with
/// [`HelloError::ShareUnsupported`] and the peer gets no frame at all.
pub async fn exchange_share_hello<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    announce: &HelloAnnouncement,
) -> Result<NegotiatedSession, HelloError> {
    exchange_encoded_hello(
        stream,
        noise,
        ours,
        encode_share_hello(ours, announce),
        PeerRequirement::ServesShares,
        std::future::ready(Ok(None)),
    )
    .await
}

/// Exchange hellos and negotiate: what every session kind runs.
async fn exchange_encoded_hello<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    our_hello: Vec<u8>,
    require: PeerRequirement,
    before_send: impl std::future::Future<Output = Result<Option<HelloWriteFence>, HelloError>>,
) -> Result<NegotiatedSession, HelloError> {
    // One deadline bounds the whole exchange: sending our hello as well as
    // reading theirs, so a peer that never reads cannot stall the send. A
    // refusal carries it, so its bye is held to the same budget.
    let deadline = Instant::now() + HELLO_DEADLINE;
    let protocol = |what: String| HelloError::Protocol { what, deadline };
    let limits = |what: String| HelloError::LimitsUnsupported { what, deadline };

    let ExchangedHellos {
        theirs,
        behind: unread_plaintext,
        quantum_safe,
    } = exchange_hellos(
        stream,
        noise,
        ours,
        &our_hello,
        require,
        deadline,
        before_send,
    )
    .await?;
    if quantum_safe && !unread_plaintext.is_empty() {
        // The keys change where the hello ends, so nothing may share its
        // Noise message.
        return Err(protocol(
            "bytes follow a hello with link_kem in its Noise message".into(),
        ));
    }
    // An empty `versions` list is outside the hello's valid ranges
    // (fed-wire §6), a limits refusal. Checked before negotiating, which
    // would otherwise report it as a version mismatch.
    if theirs.versions.is_empty() {
        return Err(limits(HelloRangeError::BadVersions.to_string()));
    }
    let Some(version) = theirs.negotiate_version(SUPPORTED_VERSIONS) else {
        // Neither list is empty, so without a common version one side is older.
        let older = OlderSide::between(SUPPORTED_VERSIONS, &theirs.versions);
        return Err(HelloError::VersionUnsupported {
            older: older.unwrap_or(OlderSide::Us),
            deadline,
        });
    };
    let peer_session_kind = theirs.session_kind().map_err(|e| limits(e.to_string()))?;
    let peer_bridge_id = theirs.bridge_id().map_err(|e| limits(e.to_string()))?;
    let subscriptions = subscriptions_negotiated(&ours.features, &theirs.features);
    if require == PeerRequirement::SubscriptionCap {
        theirs
            .validate_subscription_limit(subscriptions)
            .map_err(|e| limits(e.to_string()))?;
    }
    if peer_session_kind.initiator_only() && noise.is_initiator() {
        // Only the side that dials opens a share session (the phone) or a
        // leaf bridge (fed-wire §3.7, §3.9).
        return Err(protocol(format!(
            "{} hello from the Noise responder",
            peer_session_kind.wire_value().unwrap_or("ordinary")
        )));
    }
    theirs
        .validate_common_limits()
        .map_err(|e| limits(e.to_string()))?;
    // A share or bridge hello's identity fields are never read, so they
    // can never be stored (fed-wire §3.7, §3.9).
    let mut peer_announcement = if peer_session_kind != SessionKind::Ordinary {
        HelloAnnouncement::default()
    } else {
        theirs.announcement().map_err(|e| limits(e.to_string()))?
    };
    // The responder doesn't know yet which kind the dialer is opening.
    if matches!(
        require,
        PeerRequirement::ServesShares | PeerRequirement::LeafBridge
    ) {
        peer_announcement.lets_you_add = None;
    }
    let peer_app_version = theirs
        .app_version
        .filter(|_| peer_session_kind == SessionKind::Ordinary)
        .map(|named| *named);
    let negotiated = NegotiatedSession {
        version,
        peer_max_body_bytes: theirs.max_body_bytes,
        peer_max_in_flight: theirs.max_in_flight,
        peer_max_subscriptions: theirs
            .max_subscriptions
            .as_ref()
            .and_then(serde_json::Value::as_u64),
        peer_keepalive_interval_ms: theirs.keepalive_interval_ms,
        peer_incarnation: theirs.incarnation,
        peer_ledger_epoch: theirs.ledger_epoch,
        peer_features: theirs
            .features
            .iter()
            .filter(|feature| {
                (*feature != FEATURE_SUBSCRIBE_V1 || subscriptions)
                    && (*feature != FEATURE_FRAMED_CALLS_V1
                        || framed_calls_negotiated(&ours.features, &theirs.features))
                    && (*feature != FEATURE_ON_BEHALF_V1
                        || on_behalf_negotiated(&ours.features, &theirs.features))
                    && (*feature != FEATURE_CALL_ORIGIN_V1
                        || call_origin_negotiated(&ours.features, &theirs.features))
                    && *feature != "deferred-v1"
                    && (*feature != FEATURE_ECHO_V1
                        || ours.features.iter().any(|f| f == FEATURE_ECHO_V1))
                    && (*feature != FEATURE_EFFECTS_V2
                        || (theirs.features.iter().any(|f| f == FEATURE_EFFECTS_V1)
                            && ours.features.iter().any(|f| f == FEATURE_EFFECTS_V1)
                            && ours.features.iter().any(|f| f == FEATURE_EFFECTS_V2)))
                    && (*feature != FEATURE_LEAF_BRIDGE_V1
                        || leaf_bridge_negotiated(&ours.features, &theirs.features))
                    && (*feature != crate::remote_pair::FEATURE
                        || ours
                            .features
                            .iter()
                            .any(|offered| offered == crate::remote_pair::FEATURE))
                    && (*feature != crate::introduce::FEATURE
                        || ours
                            .features
                            .iter()
                            .any(|offered| offered == crate::introduce::FEATURE))
                    && (*feature != crate::introduce::ADDED_FEATURE
                        || ours
                            .features
                            .iter()
                            .any(|offered| offered == crate::introduce::ADDED_FEATURE))
                    && (*feature != crate::approval_key::FEATURE
                        || ours
                            .features
                            .iter()
                            .any(|offered| offered == crate::approval_key::FEATURE))
                    && (*feature != crate::approval_key::OWN_APP_FEATURE
                        || ours
                            .features
                            .iter()
                            .any(|f| f == crate::approval_key::OWN_APP_FEATURE))
                    && (*feature != crate::approval_key::RSA_FEATURE
                        || (ours
                            .features
                            .iter()
                            .any(|f| f == crate::approval_key::RSA_FEATURE)
                            && ours
                                .features
                                .iter()
                                .any(|f| f == crate::approval_key::FEATURE)
                            && theirs
                                .features
                                .iter()
                                .any(|f| f == crate::approval_key::FEATURE)))
            })
            .cloned()
            .collect(),
        peer_offered_features: theirs.features,
        peer_connection_attempt_id: theirs.connection_attempt_id,
        peer_announcement,
        peer_session_kind,
        peer_bridge_id,
        quantum_safe,
        peer_app_version,
    };
    // Parsing and negotiation can run without yielding to the deadline timer.
    if Instant::now() >= deadline {
        return Err(HelloError::Timeout);
    }
    // A peer may send frames in the same Noise message as its hello, once
    // it has our hello (fed-wire §5, §6). Keep those bytes for the session
    // driver, which assembles them under the negotiated limits.
    noise.unread_plaintext = unread_plaintext;
    Ok(negotiated)
}

/// Hello-phase failure. The caller closes the session, after sending the typed
/// bye that [`bye_code`](Self::bye_code) names, if any. The Noise handshake has
/// already authenticated the peer, so the reason reveals nothing to a stranger.
/// The variants with a bye carry the end of the hello exchange's time budget,
/// which also bounds that bye.
#[derive(Debug)]
pub enum HelloError {
    Encode(FrameEncodeError),
    Transport(TransportError),
    Timeout,
    /// Local facts no longer authorize the prepared hello, or cannot be read.
    StaleAnnouncement,
    Protocol {
        what: String,
        deadline: Instant,
    },
    LimitsUnsupported {
        what: String,
        deadline: Instant,
    },
    VersionUnsupported {
        older: OlderSide,
        deadline: Instant,
    },
    /// This side could not make its part of the second key exchange. The
    /// dialing side tells the peer, until `bye_by`; the accepting side has
    /// nothing to say before its hello.
    Internal {
        what: String,
        bye_by: Option<Instant>,
    },
    /// The accepting side can't use the dialing side's first frame. There is
    /// no bye, because this side can't know which key the other one reads
    /// with (fed-wire §3.11).
    Unreadable {
        what: String,
    },
    /// The dialing side sent a `bye` with this code instead of its hello.
    PeerBye {
        code: String,
    },
    /// The computer's hello doesn't list `share-v1`, so this side sent nothing
    /// (fed-wire §3.7).
    ShareUnsupported,
}

impl HelloError {
    /// The typed `bye` this failure warrants (fed-wire §6), if any: its code
    /// and when it must have been written by.
    fn bye(&self) -> Option<(&'static str, Instant)> {
        match self {
            Self::LimitsUnsupported { deadline, .. } => Some(("fed_limits_unsupported", *deadline)),
            Self::VersionUnsupported { deadline, .. } => {
                Some(("fed_version_unsupported", *deadline))
            }
            Self::Protocol { deadline, .. } => Some(("fed_protocol_violation", *deadline)),
            Self::Internal { bye_by, .. } => bye_by.map(|bye_by| ("fed_internal", bye_by)),
            Self::Encode(_)
            | Self::Transport(_)
            | Self::Timeout
            | Self::StaleAnnouncement
            | Self::Unreadable { .. }
            | Self::PeerBye { .. }
            | Self::ShareUnsupported => None,
        }
    }

    /// The typed `bye` code this failure warrants (fed-wire §6), if any.
    pub fn bye_code(&self) -> Option<&'static str> {
        self.bye().map(|(code, _)| code)
    }

    /// When the refusal bye must have been written by: the end of the hello
    /// exchange's budget. `None` for failures that get no bye.
    pub fn bye_deadline(&self) -> Option<Instant> {
        self.bye().map(|(_, deadline)| deadline)
    }
}

impl From<TransportError> for HelloError {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}

impl std::fmt::Display for HelloError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encode(e) => write!(f, "outbound hello: {e}"),
            Self::Transport(e) => write!(f, "transport during hello: {e}"),
            Self::Timeout => f.write_str("hello negotiation timed out"),
            Self::StaleAnnouncement => f.write_str("outbound hello is no longer current"),
            Self::Protocol { what, .. } => write!(f, "hello protocol violation: {what}"),
            Self::LimitsUnsupported { what, .. } => write!(f, "peer limits unsupported: {what}"),
            Self::VersionUnsupported { .. } => f.write_str("no common inner protocol version"),
            Self::Internal { what, .. } => write!(f, "internal error: {what}"),
            Self::Unreadable { what } => write!(f, "hello protocol violation: {what}"),
            Self::PeerBye { code } => write!(
                f,
                "the peer sent bye {} instead of its hello",
                peer_code_for_display(code)
            ),
            Self::ShareUnsupported => f.write_str("the computer does not serve share sessions"),
        }
    }
}

impl std::error::Error for HelloError {}

/// A code the peer chose, fit for one log line: no invisible characters and at
/// most 64 of the others.
fn peer_code_for_display(code: &str) -> String {
    crate::pairing::display_safe(code)
        .chars()
        .take(64)
        .collect()
}

/// How long a `bye` sent outside the session driver may take to write. The
/// session closes either way; a peer that stops reading must not hold the
/// close (and the caller's connection setup) open longer than this.
pub const BYE_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Longest `message` a bounded `bye` carries. The text can quote a value the
/// peer sent (a key-record kind, for one), so it is cut to a fixed size
/// rather than echoing arbitrary peer input back.
const BYE_MESSAGE_MAX_BYTES: usize = 256;

/// Why a bounded `bye` was not delivered.
#[derive(Debug)]
pub enum ByeSendError {
    Encode(FrameEncodeError),
    Transport(TransportError),
    /// The write did not finish within its deadline or [`BYE_WRITE_TIMEOUT`].
    Timeout,
}

impl std::fmt::Display for ByeSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encode(e) => write!(f, "outbound bye: {e}"),
            Self::Transport(e) => write!(f, "transport while sending the bye: {e}"),
            Self::Timeout => f.write_str("the bye was not written in time"),
        }
    }
}

impl std::error::Error for ByeSendError {}

/// Write one `bye {code, message}` frame directly on a Noise session that no
/// [`SessionDriver`] owns yet, as the last frame before the caller closes it.
///
/// `message` is cut to 256 bytes on a character boundary. The write is cut
/// off after [`BYE_WRITE_TIMEOUT`]; after an error or a timeout the stream is
/// unusable and the caller must drop it.
pub async fn send_bye_bounded<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    code: &str,
    message: &str,
) -> Result<(), ByeSendError> {
    let mut end = message.len().min(BYE_MESSAGE_MAX_BYTES);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    let header = bye_header(code, &message[..end]);
    #[cfg(debug_assertions)]
    debug_assert_header_valid(&header);
    let frame = encode_frame(&header, &[]).map_err(ByeSendError::Encode)?;
    send_standalone_frame_bounded(stream, noise, &frame, Instant::now() + BYE_WRITE_TIMEOUT).await
}

/// Send a leaf bridge's `bridge_ready` (fed-wire §3.9) as a Noise record of
/// its own, under the same fixed write timeout as a pre-driver bye. A bridge
/// never starts a session driver; once this frame is written, every later
/// record from this side carries raw leaf bytes, so nothing may share its
/// record.
pub async fn send_bridge_ready_bounded<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
) -> Result<(), ByeSendError> {
    let frame =
        encode_frame(&crate::bridge::bridge_ready_header(), &[]).map_err(ByeSendError::Encode)?;
    debug_assert!(frame.len() <= crate::transport::MAX_PLAINTEXT);
    send_standalone_frame_bounded(stream, noise, &frame, Instant::now() + BYE_WRITE_TIMEOUT).await
}

/// The only terminal outcomes permitted on a quarantined QR session.
pub enum PairingResult {
    Granted,
    Declined,
    Expired,
}

/// Pairing has no driver or hello, so its sole terminal frame uses the same
/// bounded pre-driver writer as a refusal, without an ordinary bye's message.
pub async fn send_pairing_result_bounded<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    result: PairingResult,
) -> Result<(), ByeSendError> {
    let frame = match result {
        PairingResult::Granted => crate::pairing::granted_frame(),
        PairingResult::Declined => crate::pairing::declined_frame(),
        PairingResult::Expired => crate::pairing::expired_frame(),
    };
    send_standalone_frame_bounded(stream, noise, &frame, Instant::now() + BYE_WRITE_TIMEOUT).await
}

/// Write an already encoded frame on a Noise stream without a session driver.
/// The write must finish by the caller's deadline and within [`BYE_WRITE_TIMEOUT`].
/// Drop the stream on error or cancellation: a partial record cannot be retried.
pub async fn send_standalone_frame_bounded<S: AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    frame: &[u8],
    deadline: Instant,
) -> Result<(), ByeSendError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(ByeSendError::Timeout);
    }
    let deadline = deadline.min(now + BYE_WRITE_TIMEOUT);
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => Err(ByeSendError::Timeout),
        result = send_plaintext(stream, noise, frame) => result.map_err(ByeSendError::Transport),
    }
}

/// Tell the peer why its hello was refused (fed-wire §6) before the caller
/// closes the session.
///
/// Writes `bye {code}` only when [`HelloError::bye_code`] names one, and
/// returns whether it did; transport errors and timeouts get no bye. If the
/// dialing side has not sent its hello, the bye takes its place. The Noise
/// handshake has completed by the time a hello fails, so the reason goes only
/// to an authenticated peer. The write is bounded as in
/// [`send_bye_bounded`], and must also finish by the error's
/// [`bye_deadline`](HelloError::bye_deadline), the end of the hello budget.
pub async fn send_hello_refusal_bye<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    error: &HelloError,
) -> Result<bool, ByeSendError> {
    let (Some(code), Some(deadline)) = (error.bye_code(), error.bye_deadline()) else {
        return Ok(false);
    };
    if Instant::now() >= deadline {
        return Err(ByeSendError::Timeout);
    }
    tokio::time::timeout_at(
        deadline,
        send_bye_bounded(stream, noise, code, &error.to_string()),
    )
    .await
    .map_err(|_| ByeSendError::Timeout)??;
    Ok(true)
}

/// Run the post-hello session loop until close. Owns the stream and Noise
/// state; communicates through the returned channels.
///
/// The composition layer receives [`SessionEvent`]s and sends
/// [`SessionCommand`]s. `Closed` is always the last event.
pub struct SessionDriver<S> {
    stream: Option<S>,
    noise: NoiseSession,
    negotiated: NegotiatedSession,
    ours: HelloParams,
    confirmed_watermark: Option<EffectRef>,
    prior_watermarks: std::collections::VecDeque<EffectRef>,
    prior_watermark_next: bool,
    subscription_high_water: Option<u64>,
    events: mpsc::Sender<SessionEvent>,
    commands: mpsc::Receiver<SessionCommand>,
    /// Lets a [`ByeTrigger`] queue a bye without keeping the queue open.
    bye_commands: mpsc::WeakSender<SessionCommand>,
    notices: mpsc::Receiver<QueuedNotice>,
    /// Taken by the pump when it starts.
    echo_requests: Option<mpsc::Receiver<EchoRequest>>,
    /// Whether echo members mean anything on this session.
    echo_v1: bool,
    open_echo: Option<OpenEcho>,
    /// The newest value the peer asked us to send back.
    echo_owed: Option<String>,
    receive_meter: ReceiveMeter,
    fence: Arc<SessionFence>,
    shutdown: Arc<Notify>,
    terminal_events: VecDeque<SessionEvent>,
    last_seen_unix_ms: Option<Arc<AtomicU64>>,
    last_heard: Option<Arc<crate::time::LastHeard>>,
    #[cfg(test)]
    liveness_observer: Option<Arc<std::sync::Mutex<(Instant, bool)>>>,
    #[cfg(test)]
    parked_credit_write: Option<tokio::sync::oneshot::Sender<()>>,
    #[cfg(test)]
    share_wait_observer: Option<tokio::sync::oneshot::Sender<usize>>,
    /// Runs after the pump has counted the event queue's bytes and just
    /// before it sets up its wait for the consumer's next take, with that
    /// count and whether it is about to wait.
    #[cfg(test)]
    before_consumer_wait: Option<Box<dyn FnMut(usize, bool) + Send>>,
    catalog_credits: CatalogCreditPool,
    peer_catalog_slot: Arc<Semaphore>,
    // Inbound progress must outlive each `select!` iteration: any continuing
    // command or timer arm cancels the read future after it may have consumed bytes.
    record_reader: OuterRecordReadState,
    plaintext_scratch: Vec<u8>,
    frame_scratch: Vec<u8>,
    outbound_record_scratch: Vec<u8>,
    share_serving: bool,
    share_outstanding: bool,
    share_calls: u32,
    share_bytes: usize,
    share_credits: Arc<Semaphore>,
    share_deadline: Option<Instant>,
    share_ready_receipt: Option<tokio::sync::oneshot::Sender<Instant>>,
    /// Whether any frame has arrived since `hello`. Only the first one may
    /// carry the session assertion (fed-wire §3.6.1).
    inbound_frame_seen: bool,
    /// Woken by a [`RekeyTrigger`] to start the rotation early.
    rekey_request: Arc<Notify>,
    on_retiring: Option<Box<dyn FnOnce() + Send>>,
}

/// Starts a session's rotation (fed-wire §3.5) before its own message-count
/// or age trigger fires.
///
/// A composition layer uses this when something the driver cannot see makes
/// a fresh handshake worth having: for example, a change to what this side's
/// `hello` announces, which the peer learns only from a new hello. The
/// request takes the same path as the driver's own triggers: one
/// [`SessionEvent::RekeyDue`], then the caller's drain-then-redial. A request
/// made after the session already raised `RekeyDue`, while it is closing, or
/// on a share session (which never rotates) does nothing.
///
/// The trigger holds the driver only weakly, so keeping one does not keep a
/// session alive.
#[derive(Clone)]
pub struct RekeyTrigger {
    signal: std::sync::Weak<Notify>,
}

impl RekeyTrigger {
    /// Ask the session to rotate. Returns false when its driver has stopped.
    pub fn request(&self) -> bool {
        match self.signal.upgrade() {
            Some(signal) => {
                // `notify_one` keeps the wake-up until the driver next waits,
                // so a request made while it is busy is not lost.
                signal.notify_one();
                true
            }
            None => false,
        }
    }

    /// Whether the session's driver is still running.
    pub fn is_live(&self) -> bool {
        self.signal.strong_count() > 0
    }
}

/// Ends a running session with a `bye`, written after the frames already
/// queued on it, for an owner that holds the driver rather than a
/// [`SessionHandle`]: for example one that stops the driver on shutdown and
/// wants the peer to hear why instead of seeing the transport drop.
///
/// It holds the command queue only weakly, so keeping one neither keeps the
/// session open nor hides the last handle being dropped.
#[derive(Clone)]
pub struct ByeTrigger {
    commands: mpsc::WeakSender<SessionCommand>,
    fence: Arc<SessionFence>,
}

impl ByeTrigger {
    /// Queue `bye {code}` behind the frames already queued, waiting for a
    /// queue slot as [`SessionHandle::bye`] does. Fails once the session is
    /// fenced or its driver has stopped taking commands.
    pub async fn bye(&self, code: &str) -> Result<(), SessionClosed> {
        if self.fence.is_fenced() {
            return Err(SessionClosed);
        }
        let commands = self.commands.upgrade().ok_or(SessionClosed)?;
        let slot = commands.reserve().await.map_err(|_| SessionClosed)?;
        if self.fence.is_fenced() {
            return Err(SessionClosed);
        }
        slot.send(SessionCommand::Bye {
            code: code.to_string(),
        });
        Ok(())
    }
}

/// Channel capacities: outbound commands and inbound events. Bounded so a
/// stalled composition layer applies backpressure instead of growing queues.
const CHANNEL_DEPTH: usize = 256;
/// The least body bytes a session's event queue may hold for a consumer that
/// has not taken them yet; see [`event_byte_budget`].
const EVENT_BYTE_BUDGET_FLOOR: usize = 4 * 1024 * 1024;

/// Body bytes a session's event queue may hold before the driver stops
/// reading: `max(2 x max_body_bytes, 4 MiB)` for our own body cap. The count
/// bound alone would let a stalled consumer pin [`CHANNEL_DEPTH`] maximal
/// bodies, 4 GiB at the default 16 MiB cap.
fn event_byte_budget(max_body_bytes: u64) -> usize {
    usize::try_from(max_body_bytes)
        .unwrap_or(usize::MAX)
        .saturating_mul(2)
        .max(EVENT_BYTE_BUDGET_FLOOR)
}

/// The body bytes an event holds, which the event byte budget counts.
fn event_body_len(event: &SessionEvent) -> usize {
    match event {
        SessionEvent::Frame(frame)
        | SessionEvent::ShareFrame { frame, .. }
        | SessionEvent::CatalogFrame { frame, .. } => frame.body.len(),
        _ => 0,
    }
}
/// Maximum notices queued in a session's notice lane.
pub const NOTICE_LANE_DEPTH: usize = 8;
const FRAME_SEGMENT_COUNT: usize = 4;

#[derive(Clone, Copy)]
struct FrameChunkPiece {
    segment: usize,
    start: usize,
    end: usize,
}

struct FrameChunk {
    pieces: [FrameChunkPiece; FRAME_SEGMENT_COUNT],
    piece_count: usize,
    len: usize,
}

impl FrameChunk {
    fn pieces(&self) -> &[FrameChunkPiece] {
        &self.pieces[..self.piece_count]
    }

    fn single_piece(&self) -> Option<FrameChunkPiece> {
        (self.piece_count == 1).then_some(self.pieces[0])
    }
}

/// Plans the same full plaintext chunks that slicing an encoded fed-frame
/// would produce, without first concatenating the frame's four segments.
struct FrameChunkPlan {
    segment_lengths: [usize; FRAME_SEGMENT_COUNT],
    segment: usize,
    offset: usize,
}

impl FrameChunkPlan {
    fn new(header_len: usize, body_len: usize) -> Self {
        Self {
            segment_lengths: [4, header_len, 4, body_len],
            segment: 0,
            offset: 0,
        }
    }
}

impl FrameChunkPlan {
    /// True once every byte of the frame has been handed out as a chunk.
    fn is_exhausted(&self) -> bool {
        self.segment_lengths
            .iter()
            .enumerate()
            .skip(self.segment)
            .all(|(index, len)| {
                if index == self.segment {
                    self.offset == *len
                } else {
                    *len == 0
                }
            })
    }
}

impl Iterator for FrameChunkPlan {
    type Item = FrameChunk;

    fn next(&mut self) -> Option<Self::Item> {
        let empty = FrameChunkPiece {
            segment: 0,
            start: 0,
            end: 0,
        };
        let mut chunk = FrameChunk {
            pieces: [empty; FRAME_SEGMENT_COUNT],
            piece_count: 0,
            len: 0,
        };

        while chunk.len < MAX_PLAINTEXT && self.segment < FRAME_SEGMENT_COUNT {
            let segment_len = self.segment_lengths[self.segment];
            if self.offset == segment_len {
                self.segment += 1;
                self.offset = 0;
                continue;
            }

            let take = (segment_len - self.offset).min(MAX_PLAINTEXT - chunk.len);
            chunk.pieces[chunk.piece_count] = FrameChunkPiece {
                segment: self.segment,
                start: self.offset,
                end: self.offset + take,
            };
            chunk.piece_count += 1;
            chunk.len += take;
            self.offset += take;
        }

        (chunk.len > 0).then_some(chunk)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SessionDriver<S> {
    /// Wire up a driver plus its handle/event pair with an effectively
    /// unbounded process pool. Production callers should inject their daemon's
    /// documented pool with [`new_with_catalog_credit_pool`](Self::new_with_catalog_credit_pool).
    pub fn new(
        stream: S,
        noise: NoiseSession,
        negotiated: NegotiatedSession,
        ours: HelloParams,
    ) -> (Self, SessionHandle, mpsc::Receiver<SessionEvent>) {
        Self::new_with_catalog_credit_pool(
            stream,
            noise,
            negotiated,
            ours,
            CatalogCreditPool::default(),
        )
    }

    /// Wire up a driver with a process-wide catalog byte-credit pool.
    pub fn new_with_catalog_credit_pool(
        stream: S,
        noise: NoiseSession,
        negotiated: NegotiatedSession,
        ours: HelloParams,
        catalog_credits: CatalogCreditPool,
    ) -> (Self, SessionHandle, mpsc::Receiver<SessionEvent>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(CHANNEL_DEPTH);
        let (notice_tx, notice_rx) = mpsc::channel(NOTICE_LANE_DEPTH);
        let (evt_tx, evt_rx) = mpsc::channel(CHANNEL_DEPTH);
        let (echo_tx, echo_rx) = mpsc::channel(1);
        let echo_v1 = negotiated.peer_supports_echo();
        let fence = Arc::new(SessionFence::new());
        let shutdown = Arc::new(Notify::new());
        let peer_max_body_bytes = negotiated.peer_max_body_bytes;
        let call_origin_v1 = negotiated.peer_supports_call_origin();
        let receive_meter = ReceiveMeter::new();
        let receive_clock = receive_meter.clock();
        (
            Self {
                stream: Some(stream),
                noise,
                negotiated,
                ours,
                confirmed_watermark: None,
                prior_watermarks: std::collections::VecDeque::new(),
                prior_watermark_next: false,
                subscription_high_water: None,
                events: evt_tx,
                bye_commands: cmd_tx.downgrade(),
                commands: cmd_rx,
                notices: notice_rx,
                echo_requests: Some(echo_rx),
                echo_v1,
                open_echo: None,
                echo_owed: None,
                receive_meter,
                fence: Arc::clone(&fence),
                shutdown: Arc::clone(&shutdown),
                terminal_events: VecDeque::new(),
                last_seen_unix_ms: None,
                last_heard: None,
                #[cfg(test)]
                liveness_observer: None,
                #[cfg(test)]
                parked_credit_write: None,
                #[cfg(test)]
                share_wait_observer: None,
                #[cfg(test)]
                before_consumer_wait: None,
                catalog_credits,
                peer_catalog_slot: Arc::new(Semaphore::new(1)),
                record_reader: OuterRecordReadState::buffered(),
                plaintext_scratch: Vec::new(),
                frame_scratch: Vec::new(),
                outbound_record_scratch: Vec::with_capacity(4 + MAX_NOISE_MESSAGE),
                share_serving: false,
                share_outstanding: false,
                share_calls: 0,
                share_bytes: 0,
                share_credits: Arc::new(Semaphore::new(crate::share::SHARE_PEER_BYTES_MAX)),
                share_deadline: None,
                share_ready_receipt: None,
                inbound_frame_seen: false,
                rekey_request: Arc::new(Notify::new()),
                on_retiring: None,
            },
            SessionHandle {
                peer_max_body_bytes,
                call_origin_v1,
                echo_v1,
                tx: cmd_tx,
                notices: notice_tx,
                echoes: echo_tx,
                receive_clock,
                fence,
                _lifetime: Arc::new(HandleLifetime { shutdown }),
            },
            evt_rx,
        )
    }

    /// Serve only the phone-to-computer share vocabulary, without session rotation.
    /// The session driver refuses new declarations at or after expiry.
    /// In fed-module, `share_serving` admits each assembled call and records its outcome.
    pub fn serving_shares(mut self) -> Self {
        self.share_serving = true;
        self
    }

    /// All sessions of a phone key must use the same reservation pool.
    pub fn with_share_credits(mut self, credits: Arc<Semaphore>) -> Self {
        self.share_credits = credits;
        self
    }

    /// Report when the last byte of `share_ready` is written, which is when
    /// the driver starts the lifetime budget.
    pub fn with_share_ready_receipt(
        mut self,
        receipt: tokio::sync::oneshot::Sender<Instant>,
    ) -> Self {
        self.share_ready_receipt = Some(receipt);
        self
    }

    /// Observe authenticated nonempty inbound records, including partial-frame
    /// progress, with a relaxed Unix-millisecond store. Zero means unseen.
    /// The caller can reuse the atomic across reconnects; no observer is installed
    /// by default. Empty or rejected records do not renew this liveness signal.
    pub fn observe_last_seen(&mut self, timestamp: Arc<AtomicU64>) {
        self.last_seen_unix_ms = Some(timestamp);
    }

    /// Record the arrival of every authenticated nonempty record, like
    /// [`Self::observe_last_seen`], on a clock that goes on while the device
    /// sleeps.
    pub fn observe_last_heard(&mut self, last_heard: Arc<crate::time::LastHeard>) {
        self.last_heard = Some(last_heard);
    }

    /// Prepare the keepalive that carries our open echo request, the answer we
    /// owe the peer, or both. `None` when neither is waiting.
    fn take_echo_frame(&mut self) -> Option<PendingOutboundFrame> {
        let asks = self.open_echo.as_mut().filter(|open| !open.prepared);
        let echoed = self.echo_owed.take();
        if asks.is_none() && echoed.is_none() {
            return None;
        }
        let echo = asks.map(|open| {
            open.prepared = true;
            open.value.as_str()
        });
        let header = echo_keepalive_header(echo, echoed.as_deref());
        let carries_request = echo.is_some();
        let mut frame = PendingOutboundFrame::new(header, Vec::new());
        frame.carries_echo_request = carries_request;
        Some(frame)
    }

    /// A handle that starts this session's rotation early; see [`RekeyTrigger`].
    pub fn rekey_trigger(&self) -> RekeyTrigger {
        RekeyTrigger {
            signal: Arc::downgrade(&self.rekey_request),
        }
    }

    /// A handle that ends this session with a `bye` written after the frames
    /// already queued on it; see [`ByeTrigger`].
    pub fn bye_trigger(&self) -> ByeTrigger {
        ByeTrigger {
            commands: self.bye_commands.clone(),
            fence: Arc::clone(&self.fence),
        }
    }

    /// Run once when the driver first closes or announces rotation, before
    /// waiting to deliver events to the owner. The observer must be cheap,
    /// non-blocking and lock-free: it may signal cancellation, but must not
    /// do I/O or consult a store. A panic is contained and logged.
    pub fn observe_retirement(&mut self, observer: impl FnOnce() + Send + 'static) {
        self.on_retiring = Some(Box::new(observer));
    }

    fn notify_retiring(&mut self) {
        if let Some(observer) = self.on_retiring.take() {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(observer)).is_err() {
                tracing::error!("session retirement observer panicked");
            }
        }
    }

    /// The session loop. Consumes the driver; resolves when the session ends.
    pub async fn run(mut self) {
        let (reason, linger) = self.pump().await;
        self.commands.close();
        // Release all other driver-owned resources before waiting for room in
        // the event channel. The stream is kept only by a closing linger,
        // which is bounded, so Closed delivery cannot hold EOF up.
        let events = self.events.clone();
        let terminal_events = std::mem::take(&mut self.terminal_events);
        drop(self);
        let deliver = async {
            for event in terminal_events {
                if events.send(event).await.is_err() {
                    return false;
                }
            }
            true
        };
        // Already authenticated events go to the consumer while the driver
        // lingers, so an owner that stops waiting at its own deadline has
        // them. Closed follows the linger: an owner that stops the driver on
        // Closed must not cut the linger short.
        let delivered = match linger {
            Some(linger) => tokio::join!(deliver, linger.run()).0,
            None => deliver.await,
        };
        if delivered {
            let _ = events.send(SessionEvent::Closed(reason)).await;
        }
    }

    async fn pump(&mut self) -> (CloseReason, Option<Linger<S>>) {
        let stream = self.stream.take().expect("driver stream already consumed");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let share_v2 = share_v2_negotiated(&self.ours.features, &self.negotiated.peer_features);
        let mut assembler =
            FrameAssembler::new(self.ours.max_body_bytes as usize).with_share_v2(share_v2);
        if self.share_serving {
            assembler.pause_share_bodies();
        }
        let window =
            Duration::from_millis(self.negotiated.peer_keepalive_interval_ms.saturating_mul(3));
        let keepalive_every = Duration::from_millis(self.ours.keepalive_interval_ms);
        let now = Instant::now();
        let mut stale_at = now + window;
        let mut next_keepalive = now + keepalive_every;
        let mut rekey_at = if self.noise.is_initiator() {
            now + Duration::from_secs(24 * 60 * 60)
        } else {
            far_future()
        };
        let mut rekey_notified = false;
        let mut assembly_at: Option<Instant> = None;
        // The budget `assembly_at` was set for, which grows as the frame's
        // length fields arrive.
        let mut assembly_budget_applied = ASSEMBLY_TIMEOUT;
        let mut episode: Option<Adjudication> = None;
        let mut pending_event = None;
        let mut staged_events = VecDeque::new();
        // The body bytes of each event delivered to the channel and not yet
        // received, oldest first, and their sum. The consumer takes events in
        // order, so the channel's current length tells how many of the oldest
        // have left it.
        let event_byte_budget = event_byte_budget(self.ours.max_body_bytes);
        let mut delivered_bodies: VecDeque<usize> = VecDeque::new();
        let mut queued_body_bytes = 0usize;
        // Set once the consumer has closed the event queue. Nothing more can
        // be delivered, so the pump stops counting the queue and waiting on it:
        // a closed queue fails every wait at once, and a wait that is always
        // ready would starve the write of the bye.
        let mut events_closed = false;
        let mut credit = None;
        let mut acquisition: Option<CreditWait> = None;
        let mut credit_needed = None;
        let mut input_offset: Option<usize> = None;
        let mut outbound: Option<PendingOutboundFrame> = None;
        let mut queued_frame = None;
        let mut write_offset = 0;
        let mut flushing = false;
        let mut write_deadline: Option<Instant> = None;
        let mut closing: Option<CloseReason> = None;
        // Whether our own bye says that this side is restarting.
        let mut restarting = false;
        // Set once our own bye has been written and flushed, which is when
        // the close lingers before releasing the stream.
        let mut bye_written = false;
        // Whether the last pass found delivery to our own event queue blocked,
        // which leaves the peer's later bytes unread.
        let mut delivery_blocked = false;
        // Bytes the peer sent in the same Noise message as its hello are
        // assembled before anything is read from the stream.
        self.plaintext_scratch = std::mem::take(&mut self.noise.unread_plaintext);
        if !self.plaintext_scratch.is_empty() {
            input_offset = Some(0);
        }
        let fence = Arc::clone(&self.fence);
        let shutdown = Arc::clone(&self.shutdown);
        let rekey_request = Arc::clone(&self.rekey_request);
        let events = self.events.clone();
        let mut echo_requests = self.echo_requests.take().expect("pump starts once");

        let reason = 'pump: loop {
            #[cfg(test)]
            if let Some(observer) = &self.liveness_observer {
                *observer.lock().unwrap() = (stale_at, episode.is_some());
            }
            // Queue local and violation byes after the active outbound frame and
            // drop later queued frames. The active frame keeps its existing
            // write deadline; if its write fails or times out, close without a
            // bye (violation byes are best-effort under fed-wire §12). Once
            // closing, inbound traffic cannot extend the finite deadlines for
            // these final writes, and a later close cannot replace the first
            // reason or bye.
            macro_rules! close {
                ($reason:expr) => {{
                    let reason = $reason;
                    self.notify_retiring();
                    self.commands.close();
                    // A rotation announced but not yet delivered is dropped:
                    // its drain would start for a session that is ending.
                    if matches!(pending_event, Some(SessionEvent::RekeyDue { .. })) {
                        pending_event = None;
                    }
                    staged_events.retain(|event| !matches!(event, SessionEvent::RekeyDue { .. }));
                    if closing.is_none() {
                        let bye = match &reason {
                            CloseReason::LocalBye { .. } if restarting => restarting_bye_header(),
                            CloseReason::LocalBye { code } => bye_header(code, ""),
                            CloseReason::Violation { what } => {
                                bye_header("fed_protocol_violation", what)
                            }
                            _ => break 'pump reason,
                        };
                        if let Some(wait) = acquisition.take() {
                            stale_at = Instant::now() + wait.stale_remaining;
                        }
                        assembly_at = None;
                        episode = None;
                        input_offset = None;
                        credit_needed = None;
                        credit = None;
                        let bye = PendingOutboundFrame::new(bye, Vec::new());
                        if outbound.is_none() {
                            outbound = Some(bye);
                            queued_frame = None;
                        } else {
                            queued_frame = Some(bye);
                        }
                        closing = Some(reason);
                    }
                }};
            }

            // Fence and deadlines are checked before any synchronous assembly,
            // encryption or credit acquisition work as well as before I/O polls.
            if fence.is_fenced() {
                break 'pump fence.close_reason();
            }
            let now = Instant::now();
            if closing.is_none() && self.share_idle_deadline().is_some_and(|at| now >= at) {
                close!(CloseReason::LocalBye {
                    code: crate::share::BYE_SHARE_EXPIRED.into()
                });
            }
            // One sample of the queue's free slots serves both the byte
            // recount and the wait below for the consumer's next take: a take
            // that lands after this sample must complete that wait, or the
            // pump would sleep with room it has not counted.
            let free_slots = events.capacity();
            let in_channel = events.max_capacity() - free_slots;
            while delivered_bodies.len() > in_channel {
                queued_body_bytes -= delivered_bodies.pop_front().unwrap_or(0);
            }
            // Delivery waits for room in our own queue: a free slot for the
            // pending event, or bytes under the queue's byte budget. Either way
            // the driver stops reading, and the wait is a local overload.
            let events_blocked = pending_event.is_some() || queued_body_bytes >= event_byte_budget;
            delivery_blocked = events_blocked;
            // Receiver credit pauses inbound clocks, never a peer's obligation
            // to drain outbound bytes. Successful writes and flushes renew the
            // independent outbound progress deadline.
            if write_deadline.is_some_and(|deadline| now >= deadline) {
                break 'pump CloseReason::Stale;
            }
            if acquisition.is_none() {
                if events_blocked && now >= stale_at {
                    break 'pump CloseReason::LocalOverload {
                        queue: "session_events",
                    };
                }
                if let Some(active) = &episode {
                    if now >= active.grace_at {
                        active.log("grace_expired", stale_at);
                        break 'pump CloseReason::Stale;
                    }
                } else if now >= stale_at {
                    if closing.is_some()
                        || events_blocked
                        || input_offset.is_some()
                        || credit_needed.is_some()
                    {
                        tracing::debug!(
                            overdue_ms = now.saturating_duration_since(stale_at).as_millis(),
                            "session stale adjudication: inbound slot unavailable or closing"
                        );
                        break 'pump CloseReason::Stale;
                    }
                    episode = Some(Adjudication::new(now));
                }
                if assembly_at.is_some_and(|deadline| now >= deadline) && closing.is_none() {
                    if events_blocked {
                        // We stopped reading to wait for room in our own event
                        // queue, so the rest of the frame may be sitting unread.
                        // A local limit must not be blamed on the peer as a
                        // violation (fed-wire §10), as with the stale deadline.
                        break 'pump CloseReason::LocalOverload {
                            queue: "session_events",
                        };
                    }
                    close!(CloseReason::Violation {
                        what: "frame assembly exceeded its time budget".into()
                    });
                }
            }

            // Detect a dropped last handle even if a queued send prevents taking
            // another command. A suspended credit clock must not hide shutdown.
            if closing.is_none() && self.commands.is_closed() {
                close!(CloseReason::LocalBye {
                    code: "fed_shutdown".into()
                });
            }

            // Drain this decrypted record before asking for more socket input.
            // Deliver earlier catalog events before acquiring the next catalog's
            // credit: those events may hold the semaphore permits we need.
            if let Some(offset) = input_offset {
                if credit_needed.is_none() && acquisition.is_none() && pending_event.is_none() {
                    let (consumed, frames, malformed) = assembler
                        .feed_until_catalog_body_keeping_completed(
                            &self.plaintext_scratch[offset..],
                        );
                    input_offset = Some(offset + consumed);
                    let completed = !frames.is_empty();
                    // A body that waits for credit may already be in this
                    // record as a whole. Every other unfinished frame needs
                    // the next record.
                    let unread = self.plaintext_scratch.len() - offset - consumed;
                    let needs_more = assembler.in_progress()
                        && assembler
                            .pending_catalog_body_len()
                            .or(assembler.pending_share_body_len())
                            .is_none_or(|body| body > unread);
                    // Completed frames end their own assembly budget. Any
                    // following partial frame starts a fresh independent one.
                    if !frames.is_empty() {
                        assembly_at = None;
                    }
                    for frame in frames {
                        let held = if matches!(
                            frame.header,
                            FedHeader::Catalog { .. } | FedHeader::ShareCall { .. }
                        ) {
                            credit.take()
                        } else {
                            None
                        };
                        match self.dispatch(frame, held) {
                            Dispatch::Continue => {}
                            Dispatch::Event(event) => staged_events.push_back(*event),
                            Dispatch::Close(reason) => {
                                close!(reason);
                                break;
                            }
                        }
                    }
                    self.receive_meter
                        .record(completed, needs_more, staged_events.len());
                    if let Some(error) = malformed {
                        // The frames completed before the malformed one went
                        // out above, as they would have had the malformed bytes
                        // arrived in a later record; a peer bye among them has
                        // already ended the session, and what follows a bye is
                        // never looked at.
                        close!(CloseReason::Violation {
                            what: frame_error_label(&error).into()
                        });
                    } else if closing.is_none() {
                        credit_needed = assembler.pending_catalog_body_len();
                        if let Some(len) = assembler.pending_share_body_len() {
                            // Parsing the declaration may straddle the deadline.
                            // Charge the slot only if it is still open now.
                            if self
                                .share_idle_deadline()
                                .is_some_and(|at| Instant::now() >= at)
                            {
                                close!(CloseReason::LocalBye {
                                    code: crate::share::BYE_SHARE_EXPIRED.into()
                                });
                            } else if !self.admit_share_body(len, share_v2) {
                                close!(CloseReason::Violation { what: "share declaration exceeds session budget or overlaps a call".into() });
                            } else if assembler.pending_share_is_framed() {
                                credit_needed = Some(len);
                            } else {
                                credit = Some(BodyCredit::Share(ShareBodyOwnership::Unframed));
                                if let Some(frame) = assembler.resume_catalog_body() {
                                    match self.dispatch(frame, credit.take()) {
                                        Dispatch::Continue => {}
                                        Dispatch::Event(event) => staged_events.push_back(*event),
                                        Dispatch::Close(reason) => close!(reason),
                                    }
                                }
                            }
                        }
                        if credit_needed.is_none()
                            && offset + consumed == self.plaintext_scratch.len()
                        {
                            input_offset = None;
                        }
                        assembly_at = if assembler.in_progress() {
                            // A length field that arrived since the frame
                            // began can only grow its budget; the time
                            // already spent on the frame still counts.
                            let budget = assembly_budget(assembler.declared_frame_len());
                            let deadline = match assembly_at {
                                Some(at) => {
                                    let grown = budget.saturating_sub(assembly_budget_applied);
                                    assembly_budget_applied = assembly_budget_applied.max(budget);
                                    at + grown
                                }
                                None => {
                                    assembly_budget_applied = budget;
                                    Instant::now() + budget
                                }
                            };
                            Some(deadline)
                        } else {
                            None
                        };
                    }
                }
            }
            if pending_event.is_none() {
                pending_event = staged_events.pop_front();
            }
            // Unframed shares have no credit future to wake the pump. Drain
            // their already-decrypted body bytes before waiting for more I/O.
            if input_offset.is_some()
                && credit_needed.is_none()
                && acquisition.is_none()
                && pending_event.is_none()
                && closing.is_none()
            {
                continue;
            }
            if pending_event.is_none() && closing.is_none() && acquisition.is_none() {
                if let Some(body_len) = credit_needed.take() {
                    let now = Instant::now();
                    // Delivery backpressure consumes the stale and frame-assembly
                    // budgets; only the semaphore wait pauses those deadlines.
                    if now >= stale_at {
                        break 'pump CloseReason::Stale;
                    }
                    if assembly_at.is_some_and(|deadline| now >= deadline) {
                        close!(CloseReason::Violation {
                            what: "frame assembly exceeded its time budget".into()
                        });
                    } else {
                        acquisition = Some(if assembler.pending_share_is_framed() {
                            CreditWait::share(
                                Arc::clone(&self.share_credits),
                                body_len,
                                stale_at - now,
                                assembly_at.map(|at| at - now),
                            )
                        } else {
                            CreditWait::new(
                                self.catalog_credits.clone(),
                                Arc::clone(&self.peer_catalog_slot),
                                body_len,
                                stale_at - now,
                                assembly_at.map(|at| at - now),
                            )
                        });
                    }
                }
            }
            // An echo goes ahead of every queued frame, but never into the
            // middle of the one being written.
            if outbound.is_none() && closing.is_none() {
                outbound = self.take_echo_frame();
            }
            if outbound.is_some() && self.outbound_record_scratch.is_empty() {
                let frame = outbound.as_mut().unwrap();
                if let Some(chunk) = frame.plan.next() {
                    let (header_len, body_len) =
                        match checked_frame_lengths(frame.header.len(), frame.body.len()) {
                            Ok(lengths) => lengths,
                            Err(error) => {
                                // Every frame is size-checked before it becomes
                                // `outbound`, so this is a local bug, not the
                                // peer's doing: drop the frame and close with our
                                // own shutdown bye instead of blaming the peer.
                                tracing::error!(%error,
                                    "outbound frame failed its wire-length check");
                                outbound = queued_frame.take();
                                if outbound.is_none() {
                                    if let Some(reason) = closing.take() {
                                        break 'pump bye_not_sent(reason);
                                    }
                                }
                                close!(CloseReason::LocalBye {
                                    code: "fed_shutdown".into()
                                });
                                continue;
                            }
                        };
                    let header_len = header_len.to_le_bytes();
                    let body_len = body_len.to_le_bytes();
                    let segments: [&[u8]; 4] = [&header_len, &frame.header, &body_len, &frame.body];
                    let encrypted = if let Some(piece) = chunk.single_piece() {
                        self.noise.encrypt_outer_record_into(
                            &segments[piece.segment][piece.start..piece.end],
                            &mut self.outbound_record_scratch,
                        )
                    } else {
                        self.frame_scratch.clear();
                        for piece in chunk.pieces() {
                            self.frame_scratch.extend_from_slice(
                                &segments[piece.segment][piece.start..piece.end],
                            );
                        }
                        self.noise.encrypt_outer_record_into(
                            &self.frame_scratch,
                            &mut self.outbound_record_scratch,
                        )
                    };
                    if let Err(error) = encrypted {
                        break 'pump close_reason_from_transport(error);
                    }
                    write_offset = 0;
                    flushing = false;
                    write_deadline.get_or_insert_with(|| Instant::now() + window);
                } else {
                    let finished = outbound.as_mut().unwrap();
                    if let Some(written) = finished.written.take() {
                        let _ = written.send(());
                    }
                    if finished.carries_echo_request {
                        // A newer request that replaced this frame's is not
                        // prepared yet, so it can't be taken for written.
                        if let Some(open) = self.open_echo.as_mut().filter(|open| open.prepared) {
                            open.written = true;
                        }
                    }
                    outbound = if closing.is_none() {
                        self.take_echo_frame()
                    } else {
                        None
                    };
                    if outbound.is_none() {
                        outbound = queued_frame.take();
                    }
                    write_deadline = None;
                    if closing.is_some() {
                        // The frame that was in flight when the close began is
                        // finished. Write the bye queued behind it, or end the
                        // session if the frame just finished was the bye.
                        if outbound.is_none() {
                            bye_written = true;
                            break 'pump closing.take().unwrap();
                        }
                        continue;
                    }
                    next_keepalive = Instant::now() + keepalive_every;
                    if !self.share_serving && !rekey_notified && self.noise.needs_rekey() {
                        self.notify_retiring();
                        rekey_notified = true;
                        rekey_at = far_future();
                        staged_events.push_back(SessionEvent::RekeyDue {
                            triggered_at: Instant::now(),
                        });
                    }
                    // Prepare a promoted frame and stage any rekey event before
                    // selecting; neither needs unrelated input or a timer wake.
                    continue;
                }
            }
            let stale_timer = if acquisition.is_some() {
                far_future()
            } else {
                episode.as_ref().map_or(stale_at, |active| active.grace_at)
            };
            let assembly_timer = if acquisition.is_some() {
                far_future()
            } else {
                assembly_at.unwrap_or_else(far_future)
            };
            let share_expiry = self.share_idle_deadline();
            // Keep command FIFO ordering across an ordinary outbound frame:
            // a later bye must not overtake a queued refusal. Credit-only waits
            // still admit commands so local shutdown can end their suspension.
            let credit_waiting = acquisition.is_some();
            #[cfg(test)]
            if credit_waiting && assembler.pending_share_is_framed() {
                if let Some(observer) = self.share_wait_observer.take() {
                    let _ = observer.send(assembler.buffered_len());
                }
            }
            let events_blocked = pending_event.is_some() || queued_body_bytes >= event_byte_budget;
            let inbound_enabled = !events_blocked
                && input_offset.is_none()
                && acquisition.is_none()
                && closing.is_none();
            self.receive_meter.before_wait(
                assembler.in_progress(),
                !inbound_enabled && closing.is_none(),
                queued_body_bytes >= event_byte_budget,
            );
            // The pending event goes out when the queue has room for its body
            // too; one frame always goes out into an empty queue.
            let deliverable = pending_event.as_ref().is_some_and(|event| {
                queued_body_bytes == 0
                    || queued_body_bytes + event_body_len(event) <= event_byte_budget
            });
            // When the byte budget, not a slot, holds delivery back, wake as
            // soon as the consumer takes any event: waiting for one slot more
            // than were free when the bytes were counted completes exactly then.
            let awaiting_consumer = !deliverable && events_blocked && queued_body_bytes > 0;
            #[cfg(test)]
            if let Some(hook) = self.before_consumer_wait.as_mut() {
                hook(queued_body_bytes, awaiting_consumer);
            }
            let one_more_slot = (free_slots + 1).min(events.max_capacity());
            #[cfg(test)]
            if credit_waiting && outbound.is_some() && queued_frame.is_some() {
                if let Some(signal) = self.parked_credit_write.take() {
                    let _ = signal.send(());
                }
            }
            let mut bounded_reader = BudgetReader {
                reader: &mut reader,
                episode: &mut episode,
                turn: 0,
            };
            tokio::select! {
                biased;
                () = fence.cancelled() => break 'pump fence.close_reason(),
                () = sleep_until(write_deadline.unwrap_or_else(far_future)), if write_deadline.is_some() => {},
                () = sleep_until(stale_timer) => {},
                () = sleep_until(assembly_timer), if closing.is_none() => {},
                () = sleep_until(share_expiry.unwrap_or_else(far_future)), if share_expiry.is_some() && closing.is_none() => {},
                () = shutdown.notified(), if closing.is_none() => {
                    close!(CloseReason::LocalBye { code: "fed_shutdown".into() });
                },
                // A session that is already closing announces no rotation:
                // the rotation drain would start for a session that is ending.
                () = sleep_until(rekey_at), if !self.share_serving && !rekey_notified && closing.is_none() => {
                    self.notify_retiring();
                    rekey_notified = true;
                    rekey_at = far_future();
                    staged_events.push_back(SessionEvent::RekeyDue { triggered_at: Instant::now() });
                },
                () = rekey_request.notified(), if !self.share_serving && !rekey_notified && closing.is_none() => {
                    self.notify_retiring();
                    rekey_notified = true;
                    rekey_at = far_future();
                    staged_events.push_back(SessionEvent::RekeyDue { triggered_at: Instant::now() });
                },
                permit = events.reserve(), if deliverable && !events_closed => {
                    match permit {
                        Ok(permit) => {
                            let event = pending_event.take().unwrap();
                            let bytes = event_body_len(&event);
                            delivered_bodies.push_back(bytes);
                            queued_body_bytes += bytes;
                            permit.send(event);
                            self.receive_meter.delivered();
                        }
                        Err(_) => {
                            // Undeliverable events must not keep the biased permit arm
                            // ready ahead of the write that flushes the bye.
                            events_closed = true;
                            delivered_bodies.clear();
                            queued_body_bytes = 0;
                            pending_event = None;
                            staged_events.clear();
                            close!(CloseReason::LocalBye { code: "fed_shutdown".into() });
                        },
                    }
                },
                taken = events.reserve_many(one_more_slot), if awaiting_consumer && !events_closed => {
                    // The consumer took an event: the next pass recounts the
                    // queue's bytes. Dropping the reservation frees its slots.
                    if taken.is_err() {
                        events_closed = true;
                        delivered_bodies.clear();
                        queued_body_bytes = 0;
                        pending_event = None;
                        staged_events.clear();
                        close!(CloseReason::LocalBye { code: "fed_shutdown".into() });
                    }
                },
                granted = async { acquisition.as_mut().unwrap().future.as_mut().await }, if acquisition.is_some() => {
                    let wait = acquisition.take().unwrap();
                    let now = Instant::now();
                    stale_at = now + wait.stale_remaining;
                    assembly_at = wait.assembly_remaining.map(|remaining| now + remaining);
                    credit = Some(granted);
                    if let Some(frame) = assembler.resume_catalog_body() {
                        assembly_at = None;
                        match self.dispatch(frame, credit.take()) {
                            Dispatch::Continue => {},
                            Dispatch::Event(event) => staged_events.push_back(*event),
                            Dispatch::Close(reason) => close!(reason),
                        }
                    }
                },
                Some(request) = echo_requests.recv(), if closing.is_none() => {
                    let open = OpenEcho {
                        value: hex::encode(rand::random::<[u8; 16]>()),
                        request,
                        prepared: false,
                        written: false,
                    };
                    if let Some(replaced) = self.open_echo.replace(open) {
                        let _ = replaced.request.answered.send(Err(EchoError::Replaced));
                    }
                },
                // Schedule our keepalive from outbound activity only, ahead of
                // ready inbound traffic. An existing frame cannot be interleaved.
                () = sleep_until(next_keepalive), if outbound.is_none() && closing.is_none() => {
                    // Send the current prefix at least every other keepalive.
                    // A failed write ends the session; reconnect reconstructs
                    // the earlier prefixes from the durable send log.
                    let prior = if self.prior_watermark_next || self.confirmed_watermark.is_none() {
                        self.prior_watermarks.pop_front()
                    } else {
                        None
                    };
                    self.prior_watermark_next = prior.is_none();
                    let watermark = prior.as_ref().or(self.confirmed_watermark.as_ref());
                    outbound = Some(PendingOutboundFrame::new(keepalive_header(watermark), Vec::new()));
                },
                turn = async {
                    // Randomized selection gives each bounded I/O/command turn
                    // a chance while the outer biased select preserves deadlines.
                    tokio::select! {
                        result = advance_write(&mut writer, &self.outbound_record_scratch, &mut write_offset, &mut flushing), if !self.outbound_record_scratch.is_empty() => PumpTurn::Write(result),
                        turn = async {
                            // Never prefetch a notice while a frame is in flight.
                            // Main-path commands win whenever both queues are ready.
                            tokio::select! {
                                biased;
                                cmd = self.commands.recv() => PumpTurn::Command(cmd),
                                notice = self.notices.recv(), if outbound.is_none() => PumpTurn::Notice(notice),
                            }
                        }, if queued_frame.is_none() && closing.is_none() && (outbound.is_none() || credit_waiting) => turn,
                        result = self.record_reader.read_next(&mut bounded_reader), if inbound_enabled => PumpTurn::Read(result),
                        // All data-plane arms may be disabled under backpressure;
                        // park while outer delivery, credit, fence and timers run.
                        else => std::future::pending::<PumpTurn>().await,
                    }
                } => match turn {
                    PumpTurn::Write(result) => {
                    if result.is_ok() {
                        if let Some(open) = self.open_echo.as_ref().filter(|open| !open.written) {
                            open.request.progress.notify_one();
                        }
                    }
                    match result {
                        Ok(true) => {
                            self.outbound_record_scratch.clear();
                            write_deadline = Some(Instant::now() + window);
                        },
                        Ok(false) => {
                            write_deadline = Some(Instant::now() + window);
                            if flushing
                                && outbound.as_ref().is_some_and(|frame| frame.plan.is_exhausted())
                            {
                                self.note_share_frame_written(&outbound.as_ref().unwrap().header, share_v2);
                            }
                        },
                        Err(error) => break 'pump closing.take().map_or_else(|| close_reason_from_transport(TransportError::Io(error)), bye_not_sent),
                    }
                    },
                    PumpTurn::Command(mut cmd) => {
                    let written = match &mut cmd {
                        Some(SessionCommand::SendTracked { written, .. }) => written.take(),
                        _ => None,
                    };
                    match cmd {
                        Some(SessionCommand::Send(frame) | SessionCommand::SendTracked { frame, .. }) => {
                            if frame.body.len() as u64 <= self.negotiated.peer_max_body_bytes && checked_frame_lengths(frame.header_json.len(), frame.body.len()).is_ok() {
                                let mut frame = PendingOutboundFrame::from_parts(frame.header_json, frame.body);
                                frame.written = written;
                                if outbound.is_none() { outbound = Some(frame); } else { queued_frame = Some(frame); }
                            } else {
                                // `SessionHandle` checks every frame before queueing
                                // it, so this is a local bug, never the peer's:
                                // close with our own shutdown bye, not a violation.
                                log_unchecked_frame();
                                close!(CloseReason::LocalBye { code: "fed_shutdown".into() });
                            }
                        },
                        Some(SessionCommand::SetWatermark(watermark)) => {
                            let behind = self.confirmed_watermark.as_ref().is_some_and(|current| {
                                current.incarnation == watermark.incarnation && current.seq > watermark.seq
                            });
                            if !behind {
                                self.confirmed_watermark = Some(watermark);
                            }
                        }
                        Some(SessionCommand::SetPriorWatermarks(watermarks)) => self.prior_watermarks = watermarks.into(),
                        Some(SessionCommand::Bye { code }) => close!(CloseReason::LocalBye { code }),
                        Some(SessionCommand::ByeRestarting) => {
                            restarting = true;
                            close!(CloseReason::LocalBye { code: "fed_shutdown".into() });
                        }
                        Some(SessionCommand::ProtocolViolation { what }) => close!(CloseReason::Violation { what }),
                        None => close!(CloseReason::LocalBye { code: "fed_shutdown".into() }),
                    }
                    },
                    PumpTurn::Notice(notice) => {
                        if let Some(notice) = notice {
                            // Taking the frame releases its queue slot, even if
                            // its ciphertext will be blocked by the transport.
                            if !notice.ended.load(Ordering::Acquire) {
                                let mut frame = PendingOutboundFrame::from_parts(notice.frame.header_json, notice.frame.body);
                                frame.written = Some(notice.written);
                                outbound = Some(frame);
                            }
                        }
                    },
                    PumpTurn::Read(result) => {
                    if let Err(error) = result {
                        if let Some(active) = episode.take() { active.log("read_rejected", stale_at); break 'pump CloseReason::Stale; }
                        if let TransportError::OversizeRecord { .. } = error {
                            // fed-wire §2 and §12: an authenticated peer declaring an
                            // outer record over the cap commits a protocol violation,
                            // which gets the best-effort violation bye.
                            close!(CloseReason::Violation { what: error.to_string() });
                            continue;
                        }
                        break 'pump close_reason_from_transport(error);
                    }
                    let plaintext_len = match self.noise.decrypt_message_into(self.record_reader.ciphertext(), &mut self.plaintext_scratch) {
                        Ok(len) => len,
                        Err(error) => {
                            if let Some(active) = episode.take() { active.log("authentication_rejected", stale_at); break 'pump CloseReason::Stale; }
                            break 'pump close_reason_from_transport(error);
                        }
                    };
                    let authenticated_at = Instant::now();
                    self.record_reader.finish_record();
                    if let Some(mut active) = episode.take() {
                        if authenticated_at >= active.grace_at {
                            active.log("authenticated_after_grace", stale_at);
                            break 'pump CloseReason::Stale;
                        }
                        active.records -= 1;
                        if plaintext_len == 0 {
                            if active.records == 0 { active.log("empty_record_rejected", stale_at); break 'pump CloseReason::Stale; }
                            episode = Some(active);
                            continue;
                        }
                        active.log("rescued", stale_at);
                    }
                    if plaintext_len > 0 {
                        stale_at = authenticated_at + window;
                        if let Some(last_heard) = &self.last_heard {
                            last_heard.touch();
                        }
                        if let Some(timestamp) = &self.last_seen_unix_ms {
                            let now_ms = crate::time::now_ms();
                            timestamp.store(now_ms, Ordering::Relaxed);
                        }
                    }
                    input_offset = Some(0);
                    },
                },
            }
        };
        self.notify_retiring();
        #[cfg(test)]
        if let Some(observer) = &self.liveness_observer {
            *observer.lock().unwrap() = (stale_at, episode.is_some());
        }
        self.commands.close();
        drop(outbound);
        drop(queued_frame);
        drop(acquisition);
        drop(credit);
        // Already authenticated events precede Closed even when the channel is
        // full. Release permits held by catalog events before waiting to deliver
        // those events, so terminal backpressure cannot retain catalog credit.
        // A rotation not yet delivered when the session ended is dropped, as
        // it is when a close begins: nothing may rotate a session that is over.
        for mut event in pending_event
            .into_iter()
            .chain(staged_events)
            .filter(|event| !matches!(event, SessionEvent::RekeyDue { .. }))
        {
            if let SessionEvent::CatalogFrame { credit, .. } = &mut event {
                credit.release_for_startup_buffer();
            }
            self.terminal_events.push_back(event);
        }
        // A close that wrote our bye lingers, and so does one we made without
        // a bye while our own full event queue had stopped the reads: an
        // overload, or staleness found while delivery was blocked. Either way
        // the peer's later bytes are unread, and releasing the socket would
        // reset the connection and discard what we wrote before the close.
        let lingers = bye_written
            || matches!(reason, CloseReason::LocalOverload { .. })
            || (reason == CloseReason::Stale && delivery_blocked);
        let linger = lingers.then(|| Linger {
            reader,
            writer,
            fence: Arc::clone(&fence),
        });
        (reason, linger)
    }

    /// Apply the share-session state a frame changes as soon as its last byte
    /// has been handed to the writer. The phone can answer a frame the moment
    /// it arrives, so waiting for the later flush turn would let the pump read
    /// a valid share call first and refuse it as a protocol violation.
    fn note_share_frame_written(&mut self, header: &[u8], share_v2: bool) {
        if !self.share_serving {
            return;
        }
        match crate::frame::parse_header(header) {
            Ok(FedHeader::ShareReady) => {
                let written = Instant::now();
                let lifetime = if share_v2 {
                    crate::share::SHARE_V2_LIFETIME
                } else {
                    crate::share::SHARE_LIFETIME
                };
                self.share_deadline.get_or_insert(written + lifetime);
                if let Some(receipt) = self.share_ready_receipt.take() {
                    let _ = receipt.send(written);
                }
            }
            Ok(FedHeader::ShareResult { .. }) => self.share_outstanding = false,
            _ => {}
        }
    }

    // A declaration owns the slot through assembly, dispatch, and the final
    // result write. Expiry closes only an idle slot; assembly keeps its own
    // deadline and does not inherit the session's remaining lifetime.
    fn share_idle_deadline(&self) -> Option<Instant> {
        self.share_deadline.filter(|_| !self.share_outstanding)
    }

    /// Charge at the declaration, so rejected or replayed calls cannot bypass the budget.
    fn admit_share_body(&mut self, len: usize, v2: bool) -> bool {
        let calls_max = if v2 {
            crate::share::SHARE_V2_CALLS_MAX
        } else {
            crate::share::SHARE_CALLS_MAX
        };
        if self.share_deadline.is_none()
            || self.share_outstanding
            || self.share_calls >= calls_max
            || v2 && len > crate::share::SHARE_V2_BYTES_MAX.saturating_sub(self.share_bytes)
        {
            return false;
        }
        self.share_outstanding = true;
        self.share_calls += 1;
        self.share_bytes += len;
        true
    }

    fn dispatch(&mut self, frame: FedFrame, body_credit: Option<BodyCredit>) -> Dispatch {
        if self.share_serving {
            return match &frame.header {
                FedHeader::ShareCall { framed, .. }
                    if matches!(
                        (&body_credit, framed),
                        (Some(BodyCredit::Share(ShareBodyOwnership::Unframed)), false)
                            | (Some(BodyCredit::Share(ShareBodyOwnership::Framed(_))), true)
                    ) =>
                {
                    let Some(BodyCredit::Share(ownership)) = body_credit else {
                        unreachable!()
                    };
                    Dispatch::Event(Box::new(SessionEvent::ShareFrame { frame, ownership }))
                }
                FedHeader::Keepalive { .. } => Dispatch::Continue,
                // fed-wire §3.6.1: a share session never carries a build proof,
                // and an assertion on one is ignored rather than a violation.
                FedHeader::SessionAssertion { .. } | FedHeader::AndroidSessionSignature { .. } => {
                    Dispatch::Continue
                }
                FedHeader::Bye { code, .. } => {
                    Dispatch::Close(CloseReason::PeerBye { code: code.clone() })
                }
                _ => Dispatch::Close(CloseReason::Violation {
                    what: "illegal frame or overlapping call on share session".into(),
                }),
            };
        }
        let first_frame = !std::mem::replace(&mut self.inbound_frame_seen, true);
        match &frame.header {
            FedHeader::Call {
                on_behalf_of: Some(_),
                deferred: None,
                ..
            } if !self.negotiated.peer_supports_on_behalf() => {
                Dispatch::Close(CloseReason::Violation {
                    what: "on_behalf_of without on-behalf-v1".into(),
                })
            }
            FedHeader::Subscribe { .. }
            | FedHeader::Open { .. }
            | FedHeader::SubscriptionRefused { .. }
            | FedHeader::Notice { .. }
            | FedHeader::End { .. }
            | FedHeader::Unsubscribe { .. }
                if !self.negotiated.peer_supports_subscriptions() =>
            {
                Dispatch::Close(CloseReason::Violation {
                    what: "subscription frame without subscribe-v1".into(),
                })
            }
            FedHeader::Subscribe { id, .. } => {
                if self
                    .subscription_high_water
                    .is_some_and(|previous| *id <= previous)
                {
                    return Dispatch::Close(CloseReason::Violation {
                        what: "subscription id did not increase".into(),
                    });
                }
                // Record attempts before admission, so refused IDs cannot be reused.
                self.subscription_high_water = Some(*id);
                Dispatch::Event(Box::new(SessionEvent::Frame(frame)))
            }
            FedHeader::Hello(_) => {
                // Post-negotiation hello is a violation (§6).
                Dispatch::Close(CloseReason::Violation {
                    what: "hello after negotiation".into(),
                })
            }
            FedHeader::Keepalive {
                confirmed_watermark,
                confirmed_effects,
                echo,
                echoed,
            } => {
                if self.echo_v1 {
                    // Several requests that wait together get one answer, to
                    // the newest: the sender gave up on the others.
                    if echo.is_some() {
                        self.echo_owed.clone_from(echo);
                    }
                    let answered = self
                        .open_echo
                        .take_if(|open| open.prepared && echoed.as_ref() == Some(&open.value));
                    if let Some(open) = answered {
                        let _ = open.request.answered.send(Ok(()));
                    }
                }
                if confirmed_watermark.is_some() || confirmed_effects.is_some() {
                    Dispatch::Event(Box::new(SessionEvent::Keepalive {
                        confirmed_watermark: confirmed_watermark.clone(),
                        confirmed_effects: confirmed_effects.clone(),
                    }))
                } else {
                    Dispatch::Continue
                }
            }
            FedHeader::Bye {
                code, restarting, ..
            } => {
                if *restarting {
                    self.fence.peer_restarting.store(true, Ordering::Release);
                }
                Dispatch::Close(CloseReason::PeerBye { code: code.clone() })
            }
            FedHeader::ShareReady | FedHeader::ShareCall { .. } | FedHeader::ShareResult { .. } => {
                // This driver runs ordinary sessions, where share frames have
                // no meaning (fed-wire §3.7, §12). Like `pairing_result`, they
                // must close the session rather than be ignored.
                Dispatch::Close(CloseReason::Violation {
                    what: "share frame on ordinary session".into(),
                })
            }
            // `bridge_ready` exists only on a leaf bridge, which never runs
            // this driver (fed-wire §3.9, §12).
            FedHeader::BridgeReady => Dispatch::Close(CloseReason::Violation {
                what: "bridge_ready on ordinary session".into(),
            }),
            FedHeader::BridgeRequest { .. } | FedHeader::BridgeRefused { .. }
                if !self.negotiated.peer_supports_leaf_bridge() =>
            {
                Dispatch::Close(CloseReason::Violation {
                    what: "bridge frame without leaf-bridge-v1".into(),
                })
            }
            header
                if header.is_remote_pair_control()
                    && !self.negotiated.peer_supports_remote_pairing() =>
            {
                Dispatch::Close(CloseReason::Violation {
                    what: "remote pairing control frame without remote-pair-v1".into(),
                })
            }
            FedHeader::ApprovalKey(_) if !self.negotiated.peer_supports_approval_key() => {
                Dispatch::Close(CloseReason::Violation {
                    what: "approval key control frame without approval-key-v1".into(),
                })
            }
            FedHeader::OwnAppKey(_) if !self.negotiated.peer_supports_own_app_key() => {
                Dispatch::Close(CloseReason::Violation {
                    what: "own app key control frame without own-app-key-v1".into(),
                })
            }
            FedHeader::Introduce(_) if !self.negotiated.peer_supports_introductions() => {
                Dispatch::Close(CloseReason::Violation {
                    what: "introduction frame without introduce-v1".into(),
                })
            }
            FedHeader::Introduce(crate::introduce::Frame::Open { added: true, .. })
                if !self.negotiated.peer_supports_introduction_added() =>
            {
                Dispatch::Close(CloseReason::Violation {
                    what: "introduction added member without introduce-added-v1".into(),
                })
            }
            FedHeader::SessionAssertion { assertion } => match assertion {
                // Only a well-formed, bodyless assertion that is the first
                // frame after hello counts. Anything else is ignored without
                // an error, so the session itself is never affected (§3.6.1).
                Some(assertion) if first_frame && frame.body.is_empty() => {
                    Dispatch::Event(Box::new(SessionEvent::SessionAssertion {
                        assertion: assertion.clone(),
                    }))
                }
                _ => Dispatch::Continue,
            },
            FedHeader::AndroidSessionSignature { signature } => {
                // The same rule as for the App Attest form.
                if first_frame && frame.body.is_empty() {
                    Dispatch::Event(Box::new(SessionEvent::AndroidSessionSignature {
                        signature: signature.clone(),
                    }))
                } else {
                    Dispatch::Continue
                }
            }
            FedHeader::Unknown { .. } => {
                // Unknown types are ignored entirely (§5) — capability gating
                // means we never receive one that needed an answer.
                Dispatch::Continue
            }
            FedHeader::Catalog { .. } => {
                let Some(BodyCredit::Catalog(credit)) = body_credit else {
                    panic!("catalog body completed without credit")
                };
                // Keep the credit in the event: if composition is slower than the
                // peer, the next catalog waits at transport instead of being dropped
                // or accumulating in this generic event queue.
                Dispatch::Event(Box::new(SessionEvent::CatalogFrame { frame, credit }))
            }
            _ => {
                debug_assert!(body_credit.is_none());
                // Deliver call, call-frame, and cancellation traffic to the composition layer.
                Dispatch::Event(Box::new(SessionEvent::Frame(frame)))
            }
        }
    }
}

/// After observing an expired peer-silence deadline, allow one bounded
/// attempt to authenticate buffered traffic without assuming one poll drains it.
const ADJUDICATION_GRACE: Duration = Duration::from_millis(50);
const ADJUDICATION_ATTEMPTS: usize = 64;
const ADJUDICATION_RECORDS: usize = 1;
const ADJUDICATION_BYTES: usize = 4 + MAX_NOISE_MESSAGE;

// With one record and this allowance, charging pre-entry bytes cannot change
// a close decision: pre-entry + new bytes <= 4 + MAX_NOISE_MESSAGE. Guard the
// shipping limits so that this equivalence cannot silently become false.
// Test builds may deliberately shrink the allowance or alter the record count;
// their behavioral tests must fail on authentication/close, not const evaluation.
#[cfg(not(test))]
const _: () = {
    assert!(ADJUDICATION_BYTES >= 4 + MAX_NOISE_MESSAGE);
    assert!(ADJUDICATION_RECORDS == 1);
};

fn log_unchecked_frame() {
    tracing::error!("outbound frame bypassed size admission");
}

struct Adjudication {
    grace_at: Instant,
    bytes: usize,
    attempts: usize,
    records: usize,
}

impl Adjudication {
    fn new(now: Instant) -> Self {
        Self {
            grace_at: now + ADJUDICATION_GRACE,
            bytes: ADJUDICATION_BYTES,
            attempts: ADJUDICATION_ATTEMPTS,
            records: ADJUDICATION_RECORDS,
        }
    }

    fn log(&self, outcome: &'static str, stale_at: Instant) {
        tracing::debug!(
            outcome,
            overdue_ms = Instant::now()
                .saturating_duration_since(stale_at)
                .as_millis(),
            "session stale adjudication ended"
        );
    }
}

// Count only bytes newly consumed and read results that are Ready. The outer
// record reader retains its prefix and payload across cancellation and wake-ups.
struct BudgetReader<'a, R> {
    reader: &'a mut R,
    episode: &'a mut Option<Adjudication>,
    turn: usize,
}

impl<R: AsyncRead + Unpin> AsyncRead for BudgetReader<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(active) = self.episode.as_ref() {
            if Instant::now() >= active.grace_at
                || active.bytes == 0
                || active.attempts == 0
                || active.records == 0
            {
                return Poll::Ready(Err(std::io::Error::other("stale adjudication exhausted")));
            }
        }
        // Normal reads also yield bounded work, even for a byte-at-a-time
        // carrier. Pending does not spend the limit on Ready read results.
        if self.turn == ADJUDICATION_ATTEMPTS {
            self.turn = 0;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let cap = self
            .episode
            .as_ref()
            .map_or(buf.remaining(), |active| buf.remaining().min(active.bytes));
        let mut limited = ReadBuf::new(buf.initialize_unfilled_to(cap));
        let result = Pin::new(&mut *self.reader).poll_read(cx, &mut limited);
        let consumed = limited.filled().len();
        buf.advance(consumed);
        if result.is_ready() {
            self.turn += 1;
            if let Some(active) = self.episode.as_mut() {
                active.attempts -= 1;
                active.bytes -= consumed;
            }
        }
        result
    }
}

struct PendingOutboundFrame {
    header: Vec<u8>,
    body: Vec<u8>,
    plan: FrameChunkPlan,
    written: Option<oneshot::Sender<()>>,
    carries_echo_request: bool,
}

impl PendingOutboundFrame {
    fn new(header: Vec<u8>, body: Vec<u8>) -> Self {
        Self::from_parts(header, body)
    }

    fn from_parts(header: Vec<u8>, body: Vec<u8>) -> Self {
        let plan = FrameChunkPlan::new(header.len(), body.len());
        Self {
            header,
            body,
            plan,
            written: None,
            carries_echo_request: false,
        }
    }
}

struct CreditWait {
    future: Pin<Box<dyn Future<Output = BodyCredit> + Send>>,
    stale_remaining: Duration,
    assembly_remaining: Option<Duration>,
}

impl CreditWait {
    fn new(
        pool: CatalogCreditPool,
        slot: Arc<Semaphore>,
        body_len: usize,
        stale_remaining: Duration,
        assembly_remaining: Option<Duration>,
    ) -> Self {
        Self {
            future: Box::pin(
                async move { BodyCredit::Catalog(pool.acquire(&slot, body_len).await) },
            ),
            stale_remaining,
            assembly_remaining,
        }
    }

    fn share(
        pool: Arc<Semaphore>,
        body_len: usize,
        stale_remaining: Duration,
        assembly_remaining: Option<Duration>,
    ) -> Self {
        Self {
            future: Box::pin(async move {
                let charge = u32::try_from(2 * body_len).expect("share cap fits semaphore permits");
                let permit = pool
                    .acquire_many_owned(charge)
                    .await
                    .expect("share byte pool is never closed");
                BodyCredit::Share(ShareBodyOwnership::Framed(permit))
            }),
            stale_remaining,
            assembly_remaining,
        }
    }
}

// One cancellation-safe write or flush turn. The pump encrypts the next
// record only after the previous record has flushed. Save the ciphertext's
// write offset immediately after a successful write, before another await.
async fn advance_write<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    offset: &mut usize,
    flushing: &mut bool,
) -> std::io::Result<bool> {
    if !*flushing {
        let count = writer.write(&bytes[*offset..]).await?;
        if count == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        *offset += count;
        *flushing = *offset == bytes.len();
        Ok(false)
    } else {
        writer.flush().await?;
        Ok(true)
    }
}

/// How long a closing driver lingers after its bye, half-closing the stream
/// and then reading while it waits for the peer to close its side, and how
/// many bytes it discards at most.
const CLOSE_LINGER: Duration = Duration::from_secs(2);
const CLOSE_LINGER_BYTES: usize = 1024 * 1024;

/// The stream of a closing driver that has written its bye, or that closed
/// without one while peer bytes sat unread, kept for a bounded linger
/// before it is released.
///
/// Releasing a TCP socket that still holds unread input makes the kernel
/// reset the connection instead of closing it, and the reset discards
/// whatever this side wrote that has not left the machine yet: the bye, and
/// often the frame before it.
struct Linger<S> {
    reader: tokio::io::ReadHalf<S>,
    writer: tokio::io::WriteHalf<S>,
    fence: Arc<SessionFence>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Linger<S> {
    /// Half-close the stream, then read and discard inbound bytes until the
    /// peer closes its side or [`CLOSE_LINGER_BYTES`] have been discarded,
    /// and release the stream. The whole linger, the half-close included,
    /// ends within [`CLOSE_LINGER`]; on a WebSocket carrier the half-close
    /// sends the WebSocket close. The session's fence (raised through
    /// [`SessionHandle::fence`] when this side must stop writing at once, such
    /// as for a revoked peer or an owner that closes the session without a
    /// goodbye) ends the linger immediately.
    async fn run(self) {
        let Self {
            mut reader,
            mut writer,
            fence,
        } = self;
        let deadline = Instant::now() + CLOSE_LINGER;
        let lingering = async {
            if writer.shutdown().await.is_err() {
                return;
            }
            let mut discard = vec![0u8; 16 * 1024];
            let mut discarded = 0;
            while discarded < CLOSE_LINGER_BYTES {
                // Ask for no more than is left of the allowance, so short
                // reads cannot carry the total past it.
                let wanted = discard.len().min(CLOSE_LINGER_BYTES - discarded);
                match reader.read(&mut discard[..wanted]).await {
                    Ok(0) | Err(_) => return,
                    Ok(count) => discarded += count,
                }
            }
        };
        tokio::select! {
            biased;
            () = fence.cancelled() => {}
            () = sleep_until(deadline) => {}
            () = lingering => {}
        }
    }
}

enum PumpTurn {
    Write(std::io::Result<bool>),
    Command(Option<SessionCommand>),
    Notice(Option<QueuedNotice>),
    Read(Result<usize, TransportError>),
}

enum Dispatch {
    Continue,
    /// An event to stage for delivery. The pump holds at most one pending event
    /// at the select boundary and delivers it through a selectable arm, so a full
    /// events channel applies bounded backpressure instead of parking the driver
    /// inside an inline `events.send(..).await` (which would wedge the session
    /// against a full commands channel — see the refused-call-flood regression).
    /// Boxed so the enum stays small (a `SessionEvent` can carry a catalog credit).
    Event(Box<SessionEvent>),
    Close(CloseReason),
}

fn far_future() -> Instant {
    Instant::now() + Duration::from_secs(86_400 * 365)
}

fn close_reason_from_transport(error: TransportError) -> CloseReason {
    match error {
        TransportError::WsClosed { code } => CloseReason::TransportClosed { code },
        other => CloseReason::Transport {
            what: other.to_string(),
        },
    }
}

/// The close reason to report when a closing session's `bye` never reached
/// the peer. A violation keeps its reason: its bye is best-effort anyway.
fn bye_not_sent(reason: CloseReason) -> CloseReason {
    match reason {
        CloseReason::LocalBye { code } => CloseReason::LocalClose { code },
        other => other,
    }
}

fn frame_error_label(e: &FrameError) -> &'static str {
    match e {
        FrameError::HeaderTooLarge { .. } => "declared header_len over cap",
        FrameError::EmptyHeader => "zero-length header",
        FrameError::BodyTooLarge { .. } => "declared body_len over negotiated cap",
        FrameError::UnexpectedBody { .. } => "nonzero body on a bodyless type",
        FrameError::Header(_) => "header schema violation",
    }
}

async fn send_plaintext<S: AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    bytes: &[u8],
) -> Result<(), TransportError> {
    let mut record = Vec::new();
    for chunk in bytes.chunks(crate::transport::MAX_PLAINTEXT) {
        noise.encrypt_outer_record_into(chunk, &mut record)?;
        write_preframed_outer_record(stream, &record).await?;
    }
    Ok(())
}

#[cfg(test)]
async fn noise_recv<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    out: &mut Vec<u8>,
) -> Result<usize, TransportError> {
    let ciphertext = read_outer_record(stream).await?;
    let plaintext = noise.decrypt_message(&ciphertext)?;
    out.extend_from_slice(&plaintext);
    Ok(plaintext.len())
}

/// Build the header used by every production `bye` emission but one: a side
/// that is restarting sends `restarting_bye_header`.
pub fn bye_header(code: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": "bye",
        "code": code,
        "message": message,
    }))
    .expect("bye header serialization cannot fail")
}

/// The `bye` of a side that stops now and expects to be back within a minute
/// (fed-wire §9).
fn restarting_bye_header() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": "bye",
        "code": "fed_shutdown",
        "message": "",
        "restarting": true,
    }))
    .expect("bye header serialization cannot fail")
}

/// Build a keepalive header.
pub fn keepalive_header(confirmed_watermark: Option<&EffectRef>) -> Vec<u8> {
    keepalive_header_with_confirmations(confirmed_watermark, &[])
}

pub fn keepalive_header_with_confirmations(
    confirmed_watermark: Option<&EffectRef>,
    confirmed_effects: &[ConfirmedRange],
) -> Vec<u8> {
    let mut obj = serde_json::Map::new();
    obj.insert("type".into(), serde_json::Value::String("keepalive".into()));
    if let Some(watermark) = confirmed_watermark {
        obj.insert(
            "confirmed_watermark".into(),
            effect_json(&watermark.incarnation, watermark.seq),
        );
    }
    insert_confirmed_effects(&mut obj, confirmed_effects);
    serde_json::to_vec(&serde_json::Value::Object(obj))
        .expect("keepalive header serialization cannot fail")
}

/// Build a keepalive that asks for an echo, answers one, or does both
/// (fed-wire §9). Each value is 32 lowercase hex characters.
pub fn echo_keepalive_header(echo: Option<&str>, echoed: Option<&str>) -> Vec<u8> {
    let mut obj = serde_json::Map::new();
    obj.insert("type".into(), "keepalive".into());
    for (member, value) in [("echo", echo), ("echoed", echoed)] {
        if let Some(value) = value {
            debug_assert!(crate::frame::valid_echo_value(value));
            obj.insert(member.into(), value.into());
        }
    }
    serde_json::to_vec(&obj).expect("keepalive header serialization cannot fail")
}

/// Build a catalog frame header (used by the composition layer; kept here so
/// the header vocabulary lives in one crate).
pub fn catalog_header(generation: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": "catalog",
        "generation": generation,
    }))
    .expect("catalog header serialization cannot fail")
}

/// Build a call header.
pub fn call_header(
    incarnation: &str,
    seq: u64,
    module: &str,
    surface: Option<&CallSurface>,
    mutating: Option<bool>,
    confirmed_watermark: Option<&EffectRef>,
    deadline_ms: u64,
) -> Vec<u8> {
    call_header_with_confirmations(
        incarnation,
        seq,
        module,
        surface,
        mutating,
        confirmed_watermark,
        &[],
        deadline_ms,
    )
}

// Keep the seven-argument call_header wrapper so existing callers still compile.
#[allow(clippy::too_many_arguments)]
pub fn call_header_with_confirmations(
    incarnation: &str,
    seq: u64,
    module: &str,
    surface: Option<&CallSurface>,
    mutating: Option<bool>,
    confirmed_watermark: Option<&EffectRef>,
    confirmed_effects: &[ConfirmedRange],
    deadline_ms: u64,
) -> Vec<u8> {
    let mut obj = serde_json::Map::new();
    obj.insert("type".into(), serde_json::Value::String("call".into()));
    obj.insert("effect".into(), effect_json(incarnation, seq));
    obj.insert(
        "module".into(),
        serde_json::Value::String(module.to_string()),
    );
    if let Some(surface) = surface {
        obj.insert(
            "surface".into(),
            serde_json::Value::String(surface.as_str().to_string()),
        );
    }
    if let Some(mutating) = mutating {
        obj.insert("mutating".into(), serde_json::Value::Bool(mutating));
    }
    if let Some(watermark) = confirmed_watermark {
        obj.insert(
            "confirmed_watermark".into(),
            effect_json(&watermark.incarnation, watermark.seq),
        );
    }
    insert_confirmed_effects(&mut obj, confirmed_effects);
    obj.insert(
        "deadline_ms".into(),
        serde_json::Value::Number(deadline_ms.into()),
    );
    serde_json::to_vec(&serde_json::Value::Object(obj))
        .expect("call header serialization cannot fail")
}

/// Build the additive claim header with the same effect and confirmation fields.
pub fn call_header_with_claim(header: &[u8], claim: Option<&serde_json::Value>) -> Vec<u8> {
    let mut value: serde_json::Value =
        serde_json::from_slice(header).expect("production call header is JSON");
    if let Some(claim) = claim {
        value["on_behalf_of"] = claim.clone();
    }
    serde_json::to_vec(&value).expect("call header serialization cannot fail")
}

/// Add call origin facts only on a session that negotiated `call-origin-v1`.
pub fn call_header_with_origin(header: &[u8], origin: &serde_json::Value) -> Vec<u8> {
    let mut value: serde_json::Value =
        serde_json::from_slice(header).expect("production call header is JSON");
    value["origin"] = origin.clone();
    serde_json::to_vec(&value).expect("call header serialization cannot fail")
}

fn insert_confirmed_effects(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    ranges: &[ConfirmedRange],
) {
    if !ranges.is_empty() {
        assert!(
            ranges.len() <= MAX_CONFIRMED_RANGES,
            "confirmed_effects exceeds the wire limit"
        );
        obj.insert("confirmed_effects".into(), serde_json::Value::Array(ranges.iter().map(|range| {
            serde_json::json!({ "incarnation": range.incarnation, "from": range.from, "to": range.to })
        }).collect()));
    }
}

/// Build a call_frame header.
pub fn call_frame_header(
    incarnation: &str,
    seq: u64,
    k: &str,
    binary: bool,
    last: bool,
    body_omitted: bool,
) -> Vec<u8> {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "type".into(),
        serde_json::Value::String("call_frame".into()),
    );
    obj.insert("effect".into(), effect_json(incarnation, seq));
    obj.insert("k".into(), serde_json::Value::String(k.to_string()));
    obj.insert("binary".into(), serde_json::Value::Bool(binary));
    obj.insert("last".into(), serde_json::Value::Bool(last));
    if body_omitted {
        obj.insert("body_omitted".into(), serde_json::Value::Bool(true));
    }
    serde_json::to_vec(&serde_json::Value::Object(obj))
        .expect("call_frame header serialization cannot fail")
}

/// Build a call_cancel header.
pub fn call_cancel_header(incarnation: &str, seq: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": "call_cancel",
        "effect": { "incarnation": incarnation, "seq": seq },
    }))
    .expect("call_cancel header serialization cannot fail")
}

/// Build an effect_status header.
pub fn effect_status_header(incarnation: &str, seq: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": "effect_status",
        "effect": { "incarnation": incarnation, "seq": seq },
    }))
    .expect("effect_status header serialization cannot fail")
}

/// Build a list query without altering the legacy single-ID request format.
pub fn effect_status_list_header(query_id: u64, effects: &[EffectRef]) -> Vec<u8> {
    assert!(!effects.is_empty() && effects.len() <= MAX_LIST_EFFECTS);
    serde_json::to_vec(&serde_json::json!({
        "type": "effect_status_list",
        "query_id": query_id,
        "effects": effects.iter().map(|effect| effect_json(&effect.incarnation, effect.seq)).collect::<Vec<_>>(),
    })).expect("list query serialization cannot fail")
}

/// Build an effect_status_result header.
pub fn effect_status_result_header(
    incarnation: &str,
    seq: u64,
    ledger_epoch: &str,
    status: EffectStatusKind,
    k: Option<CallFrameKind>,
    body_omitted: bool,
    ledger_complete: bool,
) -> Vec<u8> {
    assert!(!ledger_epoch.is_empty(), "ledger_epoch must not be empty");
    assert_eq!(
        k.is_some(),
        matches!(status, EffectStatusKind::Recorded),
        "effect_status_result k is present iff status is recorded"
    );
    assert!(
        matches!(status, EffectStatusKind::Recorded) || !body_omitted,
        "body_omitted only applies to recorded statuses"
    );
    let object = effect_status_result_object(
        incarnation,
        seq,
        ledger_epoch,
        status,
        k,
        body_omitted,
        ledger_complete,
    );
    serde_json::to_vec(&serde_json::Value::Object(object))
        .expect("effect_status_result header serialization cannot fail")
}

/// Build the `effect_status_result` header for a change that still runs: no
/// outcome is known yet, and a later question can bring it.
pub fn effect_status_running_header(incarnation: &str, seq: u64, ledger_epoch: &str) -> Vec<u8> {
    assert!(!ledger_epoch.is_empty(), "ledger_epoch must not be empty");
    let mut object = effect_status_result_object(
        incarnation,
        seq,
        ledger_epoch,
        EffectStatusKind::NotFound,
        None,
        false,
        false,
    );
    object.insert("running".into(), serde_json::Value::Bool(true));
    serde_json::to_vec(&serde_json::Value::Object(object))
        .expect("effect_status_result header serialization cannot fail")
}

fn effect_status_result_object(
    incarnation: &str,
    seq: u64,
    ledger_epoch: &str,
    status: EffectStatusKind,
    k: Option<CallFrameKind>,
    body_omitted: bool,
    ledger_complete: bool,
) -> serde_json::Map<String, serde_json::Value> {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "type".into(),
        serde_json::Value::String("effect_status_result".into()),
    );
    obj.insert("effect".into(), effect_json(incarnation, seq));
    obj.insert(
        "status".into(),
        serde_json::Value::String(status.as_str().to_string()),
    );
    if let Some(k) = k {
        obj.insert(
            "k".into(),
            serde_json::Value::String(k.as_str().to_string()),
        );
        if body_omitted {
            obj.insert("body_omitted".into(), serde_json::Value::Bool(true));
        }
    }
    obj.insert(
        "ledger_complete".into(),
        serde_json::Value::Bool(ledger_complete),
    );
    obj.insert(
        "ledger_epoch".into(),
        serde_json::Value::String(ledger_epoch.to_string()),
    );
    obj
}

/// Build one list result, or a whole-reply busy result if any body exceeds the
/// negotiated limit. `None` means the query could not be served at all.
pub fn effect_status_list_result_frame(
    query_id: u64,
    ledger_epoch: &str,
    entries: Option<&[(EffectStatusListItem, Vec<u8>)]>,
    max_body_bytes: u64,
) -> OutboundFrame {
    assert!(!ledger_epoch.is_empty(), "ledger_epoch must not be empty");
    let mut body = Vec::new();
    let mut items = Vec::new();
    if let Some(entries) = entries {
        assert!(!entries.is_empty() && entries.len() <= MAX_LIST_EFFECTS);
        for (item, bytes) in entries {
            assert_ne!(item.status, EffectStatusKind::Busy);
            assert_eq!(item.k.is_some(), item.status == EffectStatusKind::Recorded);
            assert!(!item.body_omitted || !item.body_deferred);
            assert!(
                item.status == EffectStatusKind::Recorded
                    || !item.body_omitted && !item.body_deferred
            );
            assert!(item.status != EffectStatusKind::Confirmed || item.ledger_complete);
            assert!(
                !item.running || item.status == EffectStatusKind::NotFound && !item.ledger_complete
            );
            assert!(item.status == EffectStatusKind::Recorded || bytes.is_empty());
            assert!(!(item.body_omitted || item.body_deferred) || bytes.is_empty());
            let mut item = item.clone();
            item.body_len = bytes.len() as u64;
            items.push(serde_json::json!({
                "effect": effect_json(&item.effect.incarnation, item.effect.seq),
                "status": item.status.as_str(),
                "ledger_complete": item.ledger_complete,
                "body_len": item.body_len,
            }));
            let obj = items.last_mut().unwrap().as_object_mut().unwrap();
            if let Some(k) = item.k {
                assert!(k.is_terminal());
                obj.insert("k".into(), serde_json::json!(k.as_str()));
            }
            if item.running {
                obj.insert("running".into(), serde_json::json!(true));
            }
            if item.body_omitted {
                obj.insert("body_omitted".into(), serde_json::json!(true));
            }
            if item.body_deferred {
                obj.insert("body_deferred".into(), serde_json::json!(true));
            }
            body.extend_from_slice(bytes);
        }
    }
    let busy = entries.is_none() || body.len() as u64 > max_body_bytes;
    if busy {
        body.clear();
        items.clear();
    }
    let mut header = serde_json::json!({
        "type": "effect_status_list_result",
        "query_id": query_id,
        "ledger_epoch": ledger_epoch,
        "items": items,
    });
    if busy {
        header["busy"] = serde_json::json!(true);
    }
    OutboundFrame {
        header_json: serde_json::to_vec(&header).expect("list result serialization cannot fail"),
        body,
    }
}

fn effect_json(incarnation: &str, seq: u64) -> serde_json::Value {
    serde_json::json!({ "incarnation": incarnation, "seq": seq })
}

/// Sanity-parse an outbound header in debug builds (headers we build must
/// satisfy our own inbound schema — the two-implementations-interop property
/// checked continuously).
#[cfg(debug_assertions)]
pub fn debug_assert_header_valid(header_json: &[u8]) {
    crate::frame::parse_header_for_session(header_json, true)
        .expect("outbound header must satisfy the inbound schema");
}

#[cfg(test)]
mod tests {
    include!("session_subscription_tests.rs");
    include!("session_notice_tests.rs");
    include!("session_send_permit_tests.rs");
    include!("session_share_tests.rs");
    include!("session_bridge_tests.rs");
    include!("session_assertion_tests.rs");
    include!("session_close_tests.rs");
    include!("session_echo_tests.rs");
    include!("session/receive_clock_tests.rs");
    use super::*;
    use crate::identity::DeviceKeypair;
    use crate::transport::{initiate, respond, WsCarrier};
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncWriteExt, ReadBuf};
    use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

    /// Raw network writes: calls that put bytes on the wire with no deadline
    /// of their own. Each production call must sit in a function that bounds
    /// it.
    const RAW_WRITE_CALLS: &[&str] = &[
        ".write(",
        ".poll_write(",
        ".flush(",
        "send_plaintext(",
        ".send_all(",
        "write_preframed_outer_record(",
    ];

    /// Byte ranges of the top-level items gated by `#[cfg(test)]` (a test
    /// module, a test-only helper or import). They never run in a production
    /// build. A top-level item ends at its first line ending in `;` or `}`
    /// when that is its own first line, else at the next line opening with
    /// `}` in column 0.
    fn top_level_test_gated_ranges(source: &str) -> Vec<std::ops::Range<usize>> {
        let mut lines = source.split_inclusive('\n').scan(0usize, |offset, line| {
            let start = *offset;
            *offset += line.len();
            Some((start, line))
        });
        let mut ranges = Vec::new();
        while let Some((start, line)) = lines.next() {
            if line.trim_end() != "#[cfg(test)]" {
                continue;
            }
            let mut end = start + line.len();
            let mut item = None;
            for (line_start, line) in lines.by_ref() {
                end = line_start + line.len();
                let trimmed = line.trim();
                if !(trimmed.starts_with('#') || trimmed.starts_with("//")) {
                    item = Some(trimmed);
                    break;
                }
            }
            let Some(item) = item else {
                break;
            };
            if !(item.ends_with(';') || item.ends_with('}')) {
                for (line_start, line) in lines.by_ref() {
                    end = line_start + line.len();
                    if line.starts_with('}') {
                        break;
                    }
                }
            }
            ranges.push(start..end);
        }
        ranges
    }

    /// Every production call of a [`RAW_WRITE_CALLS`] entry in `source`, as
    /// `"function: call"`, sorted. Top-level test-gated items are skipped by
    /// extent, and a nested function by its own `#[cfg(test)]` attribute.
    fn production_raw_write_sites(source: &str) -> Vec<String> {
        let gated = top_level_test_gated_ranges(source);
        let mut sites = Vec::new();
        for call in RAW_WRITE_CALLS {
            for (offset, _) in source.match_indices(call) {
                if gated.iter().any(|range| range.contains(&offset)) {
                    continue;
                }
                let fn_offset = source[..offset]
                    .rfind("fn ")
                    .expect("every raw write sits inside a named function");
                let name: String = source[fn_offset + 3..]
                    .chars()
                    .take_while(|character| character.is_alphanumeric() || *character == '_')
                    .collect();
                assert!(
                    !name.is_empty(),
                    "could not name the function containing a raw write"
                );
                let fn_line_start = source[..fn_offset].rfind('\n').map_or(0, |line| line + 1);
                let fn_gated = source[..fn_line_start]
                    .lines()
                    .rev()
                    .take_while(|line| {
                        let line = line.trim();
                        line.starts_with('#') || line.starts_with("//")
                    })
                    .any(|line| line.trim() == "#[cfg(test)]");
                if !fn_gated {
                    sites.push(format!("{name}: {call}"));
                }
            }
        }
        sites.sort();
        sites
    }

    /// Keep every raw network write in a function that bounds it. An unbounded
    /// write lets a peer that stops reading hold its caller forever; inside a
    /// `select!` arm's body it also suspends that select and disables its
    /// other arms, including their deadlines.
    ///
    /// - `advance_write` is polled only as a pump arm beside the fence and
    ///   current shared staleness deadline; it never suspends an arm body.
    /// - `HelloWriter::poll_write` and `write_hello_records` send our hello, of any session kind and from
    ///   either side, inside the one future that `exchange_hellos` races
    ///   against the hello deadline.
    /// - `send_standalone_frame_bounded` writes without a driver under the
    ///   caller's deadline and `BYE_WRITE_TIMEOUT`.
    #[test]
    fn every_raw_session_write_is_bounded() {
        // Planted control, checked before the real file. A scanner that stopped
        // matching would make this guard compare an empty set and fail only by
        // luck, so it must first find a raw write planted in a production
        // function, and skip the same write in a test-only helper and in a
        // test module.
        let planted = "fn planted_unbounded_write(stream: &mut S) {\n    stream.write(&bytes);\n}\n\
                       #[cfg(test)]\nfn planted_test_helper(stream: &mut S) {\n    stream.write(&bytes);\n}\n\
                       #[cfg(test)]\nmod tests {\n    fn planted_test(stream: &mut S) {\n        stream.flush();\n    }\n}\n";
        assert_eq!(
            production_raw_write_sites(planted),
            vec!["planted_unbounded_write: .write(".to_string()],
            "the raw-write scanner must find a planted production write and skip test-only code"
        );

        let sites = production_raw_write_sites(include_str!("session.rs"));
        let expected = vec![
            "advance_write: .flush(".to_string(),
            "advance_write: .write(".to_string(),
            "send_plaintext: write_preframed_outer_record(".to_string(),
            "send_standalone_frame_bounded: send_plaintext(".to_string(),
        ];
        assert_eq!(
            sites, expected,
            "the raw session write set changed: found {sites:?}. Route each new raw write \
             through a selectable `advance_write` arm for a driven session, \
             `send_bye_bounded` for a closing bye. Extending this list only to make this \
             test pass is the WRONG response by default. If a write genuinely cannot be bounded, \
             explain why at its call site and deliberately extend this list."
        );
        let hellos = include_str!("session/hello_exchange.rs");
        let hello_sites = production_raw_write_sites(hellos);
        assert_eq!(
            hello_sites,
            [
                "poll_write: .poll_write(",
                "write_hello_records: write_preframed_outer_record(",
            ],
            "the raw hello write set changed: found {hello_sites:?}"
        );
        let race = hellos
            .split("pub(super) async fn exchange_hellos<")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("hello_exchange.rs defines exchange_hellos");
        assert!(
            race.contains("() = sleep_until(deadline) => Err(HelloError::Timeout)")
                && race.contains("result = exchange => result,"),
            "both sides' hello writes must stay raced against the hello deadline"
        );
        let refusal = include_str!("session.rs")
            .split("pub async fn send_hello_refusal_bye<")
            .nth(1)
            .unwrap()
            .split("/// Run the post-hello session loop")
            .next()
            .unwrap();
        assert!(
            refusal.contains("timeout_at("),
            "hello refusal must retain its original hello deadline"
        );
        assert!(
            refusal.contains("send_bye_bounded("),
            "hello refusal must route through the bounded pre-driver writer"
        );

        // A leaf bridge runs no driver after `bridge_ready`. Its one pump
        // function writes both ways, each write raced against a progress
        // deadline in the same `select!`, and its closing shutdowns are under
        // a fixed timeout.
        let bridge_sites = production_raw_write_sites(include_str!("bridge.rs"));
        assert_eq!(
            bridge_sites,
            vec![
                "pump_bridge: .flush(".to_string(),
                "pump_bridge: .flush(".to_string(),
                "pump_bridge: .write(".to_string(),
                "pump_bridge: .write(".to_string(),
            ],
            "the raw bridge write set changed: found {bridge_sites:?}. Every bridge write \
             must stay a `pump_bridge` select arm raced against its progress deadline."
        );
        let pump = include_str!("bridge.rs")
            .split("pub async fn pump_bridge<")
            .nth(1)
            .expect("bridge.rs defines pump_bridge");
        assert!(
            pump.contains("sleep_until(stall_at"),
            "the bridge pump must race its writes against a progress deadline"
        );
    }

    /// A peer that never reads our hello cannot hold the exchange open: the
    /// send runs under the same deadline as the read and fails with `Timeout`.
    #[tokio::test(start_paused = true)]
    async fn hello_send_to_a_peer_that_never_reads_times_out_within_the_deadline() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        // A pipe too small for our hello, so its write blocks until bob reads,
        // which he never does.
        let (mut a, mut b) = tokio::io::duplex(64);
        let pinned = [alice.public()];
        let (na, nb) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(alice.clone()), bob.public()),
            respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned),
        );
        let (mut na, _nb) = (na.unwrap(), nb.unwrap());
        let started = Instant::now();
        let result = tokio::time::timeout(
            HELLO_DEADLINE + Duration::from_secs(5),
            exchange_hello(&mut a, &mut na, &params("alice", INC_A)),
        )
        .await
        .expect("a peer that never reads held the hello send past its deadline");
        assert!(
            matches!(result, Err(HelloError::Timeout)),
            "expected a hello timeout, got {result:?}"
        );
        assert!(
            started.elapsed() <= HELLO_DEADLINE,
            "the hello send outlived its deadline: {:?}",
            started.elapsed()
        );
        drop(b);
    }

    #[tokio::test(start_paused = true)]
    async fn two_valid_hellos_can_exceed_the_capacity_of_each_stream_direction() {
        const CAPACITY: usize = 1024;
        let padded_offer = "x".repeat(CAPACITY * 2);
        let a = params_with_features("alice", INC_A, &[&padded_offer]);
        let b = params_with_features("bob", INC_B, &[&padded_offer]);
        assert!(encode_hello(&a, &HelloAnnouncement::default()).len() > CAPACITY);
        assert!(encode_hello(&b, &HelloAnnouncement::default()).len() > CAPACITY);

        let ((_, _, alice), (_, _, bob)) =
            establish_pair_with_capacity(CarrierKind::Tcp, a, b, CAPACITY).await;
        assert_eq!(alice.peer_incarnation, INC_B);
        assert_eq!(bob.peer_incarnation, INC_A);
    }

    async fn handshake_on_test_streams(
        capacity: usize,
    ) -> (
        (tokio::io::DuplexStream, NoiseSession),
        (tokio::io::DuplexStream, NoiseSession),
    ) {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut a, mut b) = tokio::io::duplex(capacity);
        let bob_public = bob.public();
        let pinned = [alice.public()];
        let (na, nb) = tokio::join!(
            initiate(&mut a, Arc::new(alice), bob_public),
            respond(&mut b, Arc::new(bob), &pinned),
        );
        ((a, na.unwrap()), (b, nb.unwrap()))
    }

    #[tokio::test]
    async fn oversized_outer_record_during_hello_has_a_typed_refusal() {
        let ((mut local, mut noise), (mut peer, _)) = handshake_on_test_streams(1024).await;
        let too_large = u32::try_from(crate::transport::MAX_NOISE_MESSAGE + 1).unwrap();
        peer.write_all(&too_large.to_le_bytes()).await.unwrap();

        let error = exchange_hello(&mut local, &mut noise, &params("alice", INC_A))
            .await
            .unwrap_err();
        assert_eq!(error.bye_code(), Some("fed_protocol_violation"));
        assert!(error.bye_deadline().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn hello_deadline_wins_when_complete_reply_is_ready() {
        let ((mut local, mut local_noise), (mut peer, mut peer_noise)) =
            handshake_on_test_streams(1024).await;
        let ours = params("alice", INC_A);
        let exchange = exchange_hello(&mut local, &mut local_noise, &ours);
        tokio::pin!(exchange);
        let started = Instant::now();
        assert!(futures_util::poll!(exchange.as_mut()).is_pending());

        let peer_header = encode_hello(&params("bob", INC_B), &HelloAnnouncement::default());
        let peer_hello = encode_frame(&peer_header, &[]).unwrap();
        peer_noise.send_chunk(&mut peer, &peer_hello).await.unwrap();
        // The exchange is not spawned, so it cannot consume the ready hello
        // while the test clock advances to make the deadline ready as well.
        tokio::time::advance(HELLO_DEADLINE).await;
        assert_eq!(Instant::now(), started + HELLO_DEADLINE);
        let result = exchange.await;
        assert!(matches!(result, Err(HelloError::Timeout)), "{result:?}");
    }

    trait TestIo: AsyncRead + AsyncWrite + Unpin + Send {}

    impl<T> TestIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

    struct ReadProgressStream<S> {
        inner: S,
        read: usize,
        target: usize,
        reached: Option<tokio::sync::oneshot::Sender<()>>,
    }

    impl<S> ReadProgressStream<S> {
        fn new(inner: S, target: usize) -> (Self, tokio::sync::oneshot::Receiver<()>) {
            let (reached, receive_reached) = tokio::sync::oneshot::channel();
            (
                Self {
                    inner,
                    read: 0,
                    target,
                    reached: Some(reached),
                },
                receive_reached,
            )
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for ReadProgressStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = output.filled().len();
            let result = Pin::new(&mut self.inner).poll_read(context, output);
            if matches!(result, Poll::Ready(Ok(()))) {
                self.read += output.filled().len() - before;
                if self.read >= self.target {
                    if let Some(reached) = self.reached.take() {
                        let _ = reached.send(());
                    }
                }
            }
            result
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ReadProgressStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<Result<usize, std::io::Error>> {
            Pin::new(&mut self.inner).poll_write(context, bytes)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.inner).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.inner).poll_shutdown(context)
        }
    }

    struct WritePendingStream<S> {
        inner: S,
        pending: Option<tokio::sync::oneshot::Sender<()>>,
        block_writes: bool,
    }

    impl<S> WritePendingStream<S> {
        fn new(inner: S) -> (Self, tokio::sync::oneshot::Receiver<()>) {
            Self::with_blocking(inner, false)
        }

        fn blocked(inner: S) -> (Self, tokio::sync::oneshot::Receiver<()>) {
            Self::with_blocking(inner, true)
        }

        fn with_blocking(
            inner: S,
            block_writes: bool,
        ) -> (Self, tokio::sync::oneshot::Receiver<()>) {
            let (pending, receive_pending) = tokio::sync::oneshot::channel();
            (
                Self {
                    inner,
                    pending: Some(pending),
                    block_writes,
                },
                receive_pending,
            )
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for WritePendingStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(context, output)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for WritePendingStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<Result<usize, std::io::Error>> {
            if self.block_writes {
                if let Some(pending) = self.pending.take() {
                    let _ = pending.send(());
                }
                return Poll::Pending;
            }
            let result = Pin::new(&mut self.inner).poll_write(context, bytes);
            if result.is_pending() {
                if let Some(pending) = self.pending.take() {
                    let _ = pending.send(());
                }
            }
            result
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.inner).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.inner).poll_shutdown(context)
        }
    }

    type TestStream = Box<dyn TestIo>;

    #[derive(Debug, Clone, Copy)]
    enum CarrierKind {
        Tcp,
        Ws,
    }

    fn params(name: &str, incarnation: &str) -> HelloParams {
        params_with_features(name, incarnation, &[])
    }

    fn params_with_features(name: &str, incarnation: &str, features: &[&str]) -> HelloParams {
        HelloParams {
            max_subscriptions: crate::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms: 1000,
            incarnation: incarnation.to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: features
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }

    fn planned_frame_chunks(header: &[u8], body: &[u8]) -> Vec<Vec<u8>> {
        let header_len = (header.len() as u32).to_le_bytes();
        let body_len = (body.len() as u32).to_le_bytes();
        let segments: [&[u8]; FRAME_SEGMENT_COUNT] = [&header_len, header, &body_len, body];

        FrameChunkPlan::new(header.len(), body.len())
            .map(|chunk| {
                let mut bytes = Vec::with_capacity(chunk.len);
                for piece in chunk.pieces() {
                    bytes.extend_from_slice(&segments[piece.segment][piece.start..piece.end]);
                }
                bytes
            })
            .collect()
    }

    const INC_A: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";
    const INC_B: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";
    const EPOCH_A: &str = "ledger-alice";
    const EPOCH_B: &str = "ledger-bob";

    // ReadScript receives its bytes only after the driver has first been polled.
    // Manual future polling is the progress barrier: advancing paused time never
    // polls the driver behind the test's back, reproducing an executor stall.
    #[derive(Default)]
    struct ReadScript {
        bytes: VecDeque<u8>,
        cuts: VecDeque<usize>,
        reads: usize,
        eof: bool,
        pending_once: bool,
        advance_on_drain: Option<Duration>,
        block_writes: bool,
        block_flush: bool,
        write_allowance: Option<usize>,
        /// Keep the scripted peer's side open after ours is half-closed.
        peer_ignores_close: bool,
        /// Never finish half-closing our side of the stream.
        block_shutdown: bool,
    }

    struct ScriptStream {
        inner: TestStream,
        script: Arc<std::sync::Mutex<ReadScript>>,
    }

    impl AsyncRead for ScriptStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let mut script = self.script.lock().unwrap();
            if script.pending_once {
                script.pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if script.bytes.is_empty() {
                return if script.eof {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                };
            }
            let cut = script.cuts.pop_front().unwrap_or(usize::MAX);
            let count = buf.remaining().min(cut).min(script.bytes.len());
            for _ in 0..count {
                buf.put_slice(&[script.bytes.pop_front().unwrap()]);
            }
            script.reads += 1;
            if script.bytes.is_empty() {
                if let Some(duration) = script.advance_on_drain.take() {
                    // Advance paused time during the final record read, so it
                    // finishes after grace expires even though it began in time.
                    let mut advance = Box::pin(tokio::time::advance(duration));
                    let _ = advance.as_mut().poll(cx);
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let cap = {
                let script = self.script.lock().unwrap();
                if script.block_writes || script.write_allowance == Some(0) {
                    return Poll::Pending;
                }
                script
                    .write_allowance
                    .map_or(bytes.len(), |allowed| allowed.min(bytes.len()))
            };
            let result = Pin::new(&mut self.inner).poll_write(cx, &bytes[..cap]);
            if let Poll::Ready(Ok(count)) = result {
                if let Some(allowed) = self.script.lock().unwrap().write_allowance.as_mut() {
                    *allowed -= count;
                }
            }
            result
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.script.lock().unwrap().block_flush {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            // A scripted peer closes its side as soon as ours is half-closed,
            // so a closing driver's linger ends at once, as it does against a
            // peer that hangs up after reading our bye.
            {
                let mut script = self.script.lock().unwrap();
                if script.block_shutdown {
                    return Poll::Pending;
                }
                if !script.peer_ignores_close {
                    script.eof = true;
                }
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct CommandCloseWatch(TestStream, SessionHandle);

    impl Drop for CommandCloseWatch {
        fn drop(&mut self) {
            assert!(
                self.1.is_closed(),
                "command channel must close before the stream is released"
            );
        }
    }

    impl AsyncRead for CommandCloseWatch {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CommandCloseWatch {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    async fn scripted_driver() -> (
        SessionDriver<ScriptStream>,
        SessionHandle,
        mpsc::Receiver<SessionEvent>,
        TestStream,
        NoiseSession,
        Arc<std::sync::Mutex<ReadScript>>,
    ) {
        let ((stream, noise, negotiated), (peer, peer_noise, _)) =
            establish_pair(CarrierKind::Tcp).await;
        let script = Arc::new(std::sync::Mutex::new(ReadScript::default()));
        let mut ours = params("alice", INC_A);
        ours.keepalive_interval_ms = 300_000;
        let (driver, handle, events) = SessionDriver::new(
            ScriptStream {
                inner: stream,
                script: Arc::clone(&script),
            },
            noise,
            negotiated,
            ours,
        );
        (driver, handle, events, peer, peer_noise, script)
    }

    fn script_record(
        script: &Arc<std::sync::Mutex<ReadScript>>,
        noise: &mut NoiseSession,
        plaintext: &[u8],
    ) -> usize {
        let mut record = Vec::new();
        noise
            .encrypt_outer_record_into(plaintext, &mut record)
            .unwrap();
        let len = record.len();
        script.lock().unwrap().bytes.extend(record);
        len
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rescue_renews_from_authentication_and_regrants_grace() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(4)).await;
            script_record(
                &script,
                &mut noise,
                &encode_frame(&keepalive_header(None), &[]).unwrap(),
            );
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert!(
                !handle.is_closed(),
                "buffered non-empty authentication must rescue each episode"
            );
        }
        tokio::time::advance(Duration::from_millis(2999)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(
            !handle.is_closed(),
            "renewal must use authentication time, not old deadline"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(49)).await;
        assert!(
            futures_util::poll!(run.as_mut()).is_pending(),
            "the newly authenticated deadline must not start grace early"
        );
        assert!(!handle.is_closed());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Stale))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_empty_then_valid_cannot_rescue() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        // The carrier hands over the empty record alone, so the driver could
        // only see the valid record by reading past the empty one.
        let empty = script_record(&script, &mut noise, &[]);
        script.lock().unwrap().cuts.push_back(empty);
        script_record(
            &script,
            &mut noise,
            &encode_frame(&keepalive_header(None), &[]).unwrap(),
        );
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert!(handle.is_closed());
        assert!(
            !script.lock().unwrap().bytes.is_empty(),
            "never scan past the empty record"
        );
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Stale))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_grace_is_absolute_and_exact() {
        for release_ms in [49, 50, 51] {
            let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
            let mut run = Box::pin(driver.run());
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            tokio::time::advance(Duration::from_secs(3)).await;
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            tokio::time::advance(Duration::from_millis(25)).await;
            handle
                .set_watermark(EffectRef {
                    incarnation: INC_A.into(),
                    seq: 1,
                })
                .await
                .unwrap();
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            tokio::time::advance(Duration::from_millis(release_ms - 25)).await;
            script_record(
                &script,
                &mut noise,
                &encode_frame(&keepalive_header(None), &[]).unwrap(),
            );
            let result = futures_util::poll!(run.as_mut());
            if release_ms < 50 {
                assert!(result.is_pending());
                assert!(!handle.is_closed(), "a complete record at 49ms must rescue");
            } else {
                assert!(
                    result.is_ready(),
                    "bytes at/after the absolute 50ms boundary must not rescue"
                );
                assert!(matches!(
                    events.try_recv(),
                    Ok(SessionEvent::Closed(CloseReason::Stale))
                ));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_invalid_inputs_never_renew() {
        // None of these inputs can renew stale: readiness, EOF, 1-3 bytes of
        // the length prefix, truncated ciphertext, a bad MAC, or an oversize length.
        for case in 0..8 {
            let (mut driver, handle, mut events, _peer, mut noise, script) =
                scripted_driver().await;
            let expected_deadline = Instant::now() + Duration::from_secs(3);
            let observation = Arc::new(std::sync::Mutex::new((expected_deadline, false)));
            driver.liveness_observer = Some(Arc::clone(&observation));
            let mut run = Box::pin(driver.run());
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            tokio::time::advance(Duration::from_secs(3)).await;
            if case >= 5 {
                script_record(
                    &script,
                    &mut noise,
                    &encode_frame(&keepalive_header(None), &[]).unwrap(),
                );
            }
            {
                let mut data = script.lock().unwrap();
                match case {
                    0 => data.pending_once = true,
                    1 => data.eof = true,
                    2..=4 => data
                        .bytes
                        .extend((32u32).to_le_bytes().iter().take(case - 1)),
                    5 => {
                        data.bytes.pop_back();
                    }
                    6 => {
                        *data.bytes.back_mut().unwrap() ^= 1;
                    }
                    7 => {
                        data.bytes = ((MAX_NOISE_MESSAGE + 1) as u32).to_le_bytes().into();
                    }
                    _ => unreachable!(),
                }
            }
            if futures_util::poll!(run.as_mut()).is_pending() {
                tokio::time::advance(Duration::from_millis(50)).await;
                assert!(futures_util::poll!(run.as_mut()).is_ready());
            }
            assert_eq!(
                observation.lock().unwrap().0,
                expected_deadline,
                "case {case} changed the renewal decision even if grace still closed it"
            );
            assert!(
                handle.is_closed(),
                "case {case} must not renew the deadline"
            );
            assert!(
                matches!(
                    events.try_recv(),
                    Ok(SessionEvent::Closed(CloseReason::Stale))
                ),
                "case {case}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_attempt_limit_accepts_63_and_64_not_65() {
        for attempts in [63usize, 64, 65] {
            let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
            let mut run = Box::pin(driver.run());
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            // The prefix and final payload read use two attempts; single-byte
            // reads in between bring the total to the requested boundary.
            let plaintext = encode_frame(
                &call_header(INC_B, 1, "stub", None, None, None, 300_000),
                &[b'x'; 100],
            )
            .unwrap();
            script_record(&script, &mut noise, &plaintext);
            {
                let mut data = script.lock().unwrap();
                data.cuts.push_back(4);
                data.cuts.extend(std::iter::repeat_n(1, attempts - 2));
                data.pending_once = true;
            }
            tokio::time::advance(Duration::from_secs(3)).await;
            let _ = futures_util::poll!(run.as_mut());
            let _ = futures_util::poll!(run.as_mut());
            assert_eq!(
                !handle.is_closed(),
                attempts <= 64,
                "Ready read attempt boundary {attempts}"
            );
            if attempts == 65 {
                assert!(matches!(
                    events.try_recv(),
                    Ok(SessionEvent::Closed(CloseReason::Stale))
                ));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_max_record_fits_byte_allowance() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let header = call_header(INC_B, 1, "stub", None, None, None, 300_000);
        let body = vec![b'x'; MAX_PLAINTEXT - header.len() - 8];
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert_eq!(
            script_record(&script, &mut noise, &encode_frame(&header, &body).unwrap()),
            65_539
        );
        tokio::time::advance(Duration::from_secs(3)).await;
        let _ = futures_util::poll!(run.as_mut());
        assert!(
            !handle.is_closed(),
            "one maximal legal record must rescue at the byte boundary"
        );
        assert!(matches!(events.try_recv(), Ok(SessionEvent::Frame(frame)) if frame.body == body));
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_uses_partial_reader_at_every_cut() {
        let plaintext = encode_frame(&keepalive_header(None), &[]).unwrap();
        for cut in 1..plaintext.len() + 20 {
            let (driver, handle, _events, _peer, mut noise, script) = scripted_driver().await;
            let mut run = Box::pin(driver.run());
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            let mut record = Vec::new();
            noise
                .encrypt_outer_record_into(&plaintext, &mut record)
                .unwrap();
            script.lock().unwrap().bytes.extend(&record[..cut]);
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            tokio::time::advance(Duration::from_secs(3)).await;
            script.lock().unwrap().bytes.extend(&record[cut..]);
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert!(
                !handle.is_closed(),
                "cancelled reader lost prefix/payload at cut {cut}"
            );
            script_record(&script, &mut noise, &plaintext);
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert!(
                !handle.is_closed(),
                "following record must authenticate exactly once"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn two_catalogs_deliver_before_credit_wait_and_restore_saved_clock() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let mut plaintext = encode_frame(&catalog_header(1), b"first").unwrap();
        plaintext.extend(encode_frame(&catalog_header(2), b"second").unwrap());
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(&script, &mut noise, &plaintext);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        let first = events
            .try_recv()
            .expect("first event must be delivered before the second acquisition");
        assert!(matches!(first, SessionEvent::CatalogFrame { .. }));
        assert!(events.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(120)).await;
        handle
            .set_watermark(EffectRef {
                incarnation: INC_A.into(),
                seq: 1,
            })
            .await
            .unwrap();
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(
            !handle.is_closed(),
            "credit-only wait must disarm both peer deadlines"
        );
        drop(first);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::CatalogFrame { frame, .. }) if frame.body == b"second")
        );
        tokio::time::advance(Duration::from_millis(2999)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(
            !handle.is_closed(),
            "grant must restore exactly the saved stale remainder"
        );
        tokio::time::advance(Duration::from_millis(51)).await;
        // This poll first observes the expired stale deadline and starts grace.
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(50)).await;
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Stale))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn local_bye_during_credit_wait_rearms_saved_stale_remainder() {
        let (mut driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let held = driver
            .catalog_credits
            .acquire(&driver.peer_catalog_slot, 1)
            .await;
        let stream = driver.stream.take().unwrap();
        let (blocked, _barrier) = WritePendingStream::blocked(stream.inner);
        driver.stream = Some(ScriptStream {
            inner: Box::new(blocked),
            script: Arc::clone(&script),
        });
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(
            &script,
            &mut noise,
            &encode_frame(&catalog_header(1), b"held").unwrap(),
        );
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(120)).await;
        handle.bye("fed_shutdown").await.unwrap();
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(
            handle.is_closed(),
            "accepted bye must close command admission immediately"
        );
        tokio::time::advance(Duration::from_millis(2999)).await;
        assert!(
            futures_util::poll!(run.as_mut()).is_pending(),
            "do not reuse the expired pre-wait deadline"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(
            futures_util::poll!(run.as_mut()).is_ready(),
            "closing must not wait for a credit grant"
        );
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Stale))
        ));
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_releases_stream_and_credit_before_full_closed_queue() {
        let (mut driver, handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
        let pool = CatalogCreditPool::new(MAX_CATALOG_BODY_BYTES as usize);
        driver.catalog_credits = pool.clone();
        let stream = driver.stream.take().unwrap();
        driver.stream = Some(ScriptStream {
            inner: Box::new(CommandCloseWatch(stream.inner, handle.clone())),
            script: Arc::clone(&script),
        });
        for _ in 0..CHANNEL_DEPTH {
            driver
                .events
                .try_send(SessionEvent::RekeyDue {
                    triggered_at: Instant::now(),
                })
                .unwrap();
        }
        let header = catalog_header(1);
        let mut partial = (header.len() as u32).to_le_bytes().to_vec();
        partial.extend(header);
        partial.extend(MAX_CATALOG_BODY_BYTES.to_le_bytes());
        partial.push(b'x');
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(&script, &mut noise, &partial);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script.lock().unwrap().eof = true;
        assert!(
            futures_util::poll!(run.as_mut()).is_pending(),
            "Closed waits on the full event queue, not on resource release"
        );
        assert!(
            handle.is_closed(),
            "command admission must close before transport EOF"
        );
        let mut byte = [0];
        let mut eof = Box::pin(tokio::io::AsyncReadExt::read(&mut peer, &mut byte));
        assert!(
            matches!(futures_util::poll!(eof.as_mut()), Poll::Ready(Ok(0))),
            "transport must already expose EOF before Closed can be delivered"
        );
        let other_slot = Arc::new(Semaphore::new(1));
        let mut acquire = Box::pin(pool.acquire(&other_slot, MAX_CATALOG_BODY_BYTES as usize));
        assert!(
            futures_util::poll!(acquire.as_mut()).is_ready(),
            "catalog bytes must be reclaimable before Closed is consumed"
        );
        events.try_recv().unwrap();
        assert!(futures_util::poll!(run.as_mut()).is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_outbound_still_reads_and_resumes_ciphertext_offset() {
        let mut ours = params("alice", INC_A);
        ours.keepalive_interval_ms = 30_000;
        let ((stream, noise, negotiated), (peer, mut peer_noise, _)) =
            establish_pair_with_capacity(
                CarrierKind::Tcp,
                ours.clone(),
                params("bob", INC_B),
                1024,
            )
            .await;
        let (stream, blocked) = WritePendingStream::new(stream);
        let (driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, ours);
        let task = tokio::spawn(driver.run());
        let body = vec![b'x'; MAX_PLAINTEXT * 2];
        handle
            .send(OutboundFrame {
                header_json: call_header(INC_A, 1, "stub", None, None, None, 300_000),
                body: body.clone(),
            })
            .await
            .unwrap();
        blocked.await.unwrap();
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        let mut prefetched = Vec::new();
        // Each received watermark event proves the corresponding inbound
        // record was authenticated while our outbound bytes remain unread.
        for seq in 1..=4 {
            tokio::time::advance(Duration::from_secs(1)).await;
            // Drain a little ciphertext to renew outbound progress without
            // finishing the frame; inbound progress must remain independent.
            let mut drained = [0u8; 256];
            tokio::io::AsyncReadExt::read_exact(&mut peer_read, &mut drained)
                .await
                .unwrap();
            prefetched.extend(drained);
            let header = keepalive_header(Some(&EffectRef {
                incarnation: INC_B.into(),
                seq,
            }));
            let ciphertext = peer_noise
                .encrypt_message(&encode_frame(&header, &[]).unwrap())
                .unwrap();
            write_outer_record(&mut peer_write, &ciphertext)
                .await
                .unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_millis(100), events.recv())
                    .await
                    .expect("pending outbound must not block the inbound delivery barrier"),
                Some(SessionEvent::Keepalive { .. })
            ));
            assert!(
                !handle.is_closed(),
                "blocked write must not suppress authenticated inbound progress"
            );
        }
        let mut peer_read =
            tokio::io::AsyncReadExt::chain(std::io::Cursor::new(prefetched), peer_read);
        let mut assembler = FrameAssembler::new(16 * 1024 * 1024);
        let received = loop {
            let ciphertext = tokio::time::timeout(
                Duration::from_millis(200),
                read_outer_record(&mut peer_read),
            )
            .await
            .expect("outbound record must continue at its committed offset")
            .unwrap();
            let plaintext = peer_noise.decrypt_message(&ciphertext).unwrap();
            if let Some(frame) = assembler.feed(&plaintext).unwrap().into_iter().next() {
                break frame;
            }
        };
        assert_eq!(
            received.body, body,
            "partially sent ciphertext must resume without restarting or re-encryption"
        );
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn assembly_deadline_survives_rescue_with_pending_write() {
        let (driver, handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
        script.lock().unwrap().write_allowance = Some(1);
        let header = call_header(INC_B, 1, "stub", None, None, None, 300_000);
        let mut partial = encode_frame(&header, &[b'x'; 100]).unwrap();
        partial.truncate(partial.len() - 99);
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        handle
            .send(OutboundFrame {
                header_json: keepalive_header(None),
                body: Vec::new(),
            })
            .await
            .unwrap();
        script_record(&script, &mut noise, &partial);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        for _ in 0..14 {
            tokio::time::advance(Duration::from_secs(2)).await;
            script.lock().unwrap().write_allowance = Some(1);
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            tokio::time::advance(Duration::from_secs(2)).await;
            script.lock().unwrap().write_allowance = Some(1);
            // Authenticated non-empty bytes refresh stale_at while advancing
            // this partial frame, but never reset its assembly deadline.
            script_record(&script, &mut noise, b"x");
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert!(!handle.is_closed());
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        script.lock().unwrap().write_allowance = Some(1);
        // Leave staleness budget for the final writes; only the original
        // assembly deadline should begin the close, despite this fresh input.
        script_record(&script, &mut noise, b"x");
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(
            handle.is_closed(),
            "assembly expired while the write was blocked"
        );
        script.lock().unwrap().write_allowance = None;
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Violation { what }))
                if what == "frame assembly exceeded its time budget"
        ));
        let frames = frames_written_to(&mut peer, &mut noise).await;
        assert!(matches!(&frames[..], [frame, bye]
            if matches!(frame.header, FedHeader::Keepalive { .. })
            && matches!(&bye.header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")));
    }

    #[tokio::test(start_paused = true)]
    async fn inbound_activity_does_not_suppress_own_keepalive() {
        let (mut driver, handle, _events, mut peer, mut noise, script) = scripted_driver().await;
        driver.ours.keepalive_interval_ms = 1000;
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        for _ in 0..4 {
            tokio::time::advance(Duration::from_millis(250)).await;
            script_record(
                &script,
                &mut noise,
                &encode_frame(&keepalive_header(None), &[]).unwrap(),
            );
            assert!(futures_util::poll!(run.as_mut()).is_pending());
        }
        assert!(!handle.is_closed());
        let mut read = Box::pin(read_outer_record(&mut peer));
        let ciphertext = match futures_util::poll!(read.as_mut()) {
            Poll::Ready(Ok(bytes)) => bytes,
            other => panic!("own keepalive due despite continuous inbound: {other:?}"),
        };
        assert_eq!(
            noise.decrypt_message(&ciphertext).unwrap(),
            encode_frame(&keepalive_header(None), &[]).unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn credit_wait_restores_independent_assembly_remainder() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let held = driver
            .catalog_credits
            .acquire(&driver.peer_catalog_slot, 1)
            .await;
        let header = catalog_header(1);
        let mut partial = encode_frame(&header, &[b'x'; 100]).unwrap();
        partial.truncate(partial.len() - 99);
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(&script, &mut noise, &partial[..1]);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        script_record(&script, &mut noise, &partial[1..]);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(120)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        drop(held);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        for _ in 0..28 {
            tokio::time::advance(Duration::from_secs(2)).await;
            script_record(&script, &mut noise, b"x");
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert!(!handle.is_closed());
        }
        tokio::time::advance(Duration::from_millis(1999)).await;
        assert!(
            futures_util::poll!(run.as_mut()).is_pending(),
            "restore the full unspent assembly remainder"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(
            futures_util::poll!(run.as_mut()).is_ready(),
            "assembly clock must resume independently on grant"
        );
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Violation { .. }))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn fence_preempts_overdue_buffered_record_and_ready_command() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(3)).await;
        script_record(
            &script,
            &mut noise,
            &encode_frame(&keepalive_header(None), &[]).unwrap(),
        );
        handle
            .send(OutboundFrame {
                header_json: keepalive_header(None),
                body: Vec::new(),
            })
            .await
            .unwrap();
        handle.fence();
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert_eq!(
            script.lock().unwrap().reads,
            0,
            "revocation permits no more socket reads"
        );
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::Closed(CloseReason::LocalClose { code })) if code == "fed_admission_fenced")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn delivery_backpressure_with_buffered_keepalive_is_not_peer_stale() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        for _ in 0..CHANNEL_DEPTH {
            driver
                .events
                .try_send(SessionEvent::RekeyDue {
                    triggered_at: Instant::now(),
                })
                .unwrap();
        }
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(
            &script,
            &mut noise,
            &encode_frame(
                &call_header(INC_B, 1, "stub", None, None, None, 300_000),
                b"{}",
            )
            .unwrap(),
        );
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(
            &script,
            &mut noise,
            &encode_frame(&keepalive_header(None), &[]).unwrap(),
        );
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(handle.is_closed(), "receiver overload remains bounded");
        for _ in 0..CHANNEL_DEPTH {
            events.try_recv().unwrap();
        }
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert!(matches!(events.try_recv(), Ok(SessionEvent::Frame(_))));
        let closed = events.try_recv().unwrap();
        assert!(
            !matches!(closed, SessionEvent::Closed(CloseReason::Stale)),
            "our unread healthy keepalive is not evidence of peer silence: {closed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn catalog_event_backpressure_is_not_clock_credit() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        for _ in 0..CHANNEL_DEPTH {
            driver
                .events
                .try_send(SessionEvent::RekeyDue {
                    triggered_at: Instant::now(),
                })
                .unwrap();
        }
        let mut plaintext = encode_frame(&catalog_header(1), b"first").unwrap();
        plaintext.extend(encode_frame(&catalog_header(2), b"second").unwrap());
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(&script, &mut noise, &plaintext);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(
            futures_util::poll!(run.as_mut()).is_pending(),
            "Closed delivery waits on the full queue"
        );
        assert!(
            handle.is_closed(),
            "waiting to deliver a catalog must not suspend stale accounting"
        );
        for _ in 0..CHANNEL_DEPTH {
            events.try_recv().unwrap();
        }
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        match events.try_recv().unwrap() {
            SessionEvent::CatalogFrame { frame, credit } => {
                assert_eq!(frame.body, b"first");
                assert!(
                    !credit.is_held(),
                    "terminal delivery must not retain catalog permits"
                );
            }
            other => panic!("already authenticated catalog must precede Closed: {other:?}"),
        }
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::LocalOverload {
                queue: "session_events"
            }))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_handle_closes_credit_wait_with_queued_blocked_frames() {
        let (driver, handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
        let held = driver
            .catalog_credits
            .acquire(&driver.peer_catalog_slot, 1)
            .await;
        script.lock().unwrap().block_writes = true;
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(
            &script,
            &mut noise,
            &encode_frame(&catalog_header(1), b"held").unwrap(),
        );
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        for seq in 1..=2 {
            handle
                .send(OutboundFrame {
                    header_json: keepalive_header(Some(&EffectRef {
                        incarnation: INC_A.into(),
                        seq,
                    })),
                    body: Vec::new(),
                })
                .await
                .unwrap();
        }
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        // Unblocking the stream registers no wake-up, so only the dropped
        // handle can make the driver act on it.
        script.lock().unwrap().block_writes = false;
        drop(handle);
        assert!(
            futures_util::poll!(run.as_mut()).is_ready(),
            "queued sends must not hide the dropped last handle during credit suspension"
        );
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::Closed(CloseReason::LocalBye { code })) if code == "fed_shutdown")
        );
        // The close finishes the keepalive already being written, then sends
        // the bye; the keepalive queued behind it is dropped.
        let mut frames = Vec::new();
        let mut assembler = FrameAssembler::new(4096);
        while let Ok(record) = read_outer_record(&mut peer).await {
            frames.extend(
                assembler
                    .feed(&noise.decrypt_message(&record).unwrap())
                    .unwrap(),
            );
        }
        assert_eq!(frames.len(), 2, "{frames:?}");
        assert!(matches!(
            &frames[0].header,
            FedHeader::Keepalive {
                confirmed_watermark: Some(EffectRef { seq: 1, .. }),
                ..
            }
        ));
        assert!(matches!(&frames[1].header, FedHeader::Bye { code, .. } if code == "fed_shutdown"));
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn refusal_frame_finishes_before_queued_bye_despite_slow_write() {
        let mut ours = params("alice", INC_A);
        ours.keepalive_interval_ms = 30_000;
        let ((stream, noise, negotiated), (peer, mut peer_noise, _)) =
            establish_pair_with_capacity(
                CarrierKind::Tcp,
                ours.clone(),
                params("bob", INC_B),
                1024,
            )
            .await;
        let (stream, blocked) = WritePendingStream::new(stream);
        let (driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, ours);
        let task = tokio::spawn(driver.run());
        let header = call_frame_header(INC_B, 1, "error", true, true, false);
        let body = vec![b'x'; MAX_PLAINTEXT * 2];
        handle
            .send(OutboundFrame {
                header_json: header,
                body: body.clone(),
            })
            .await
            .unwrap();
        blocked.await.unwrap();
        handle.bye("fed_shutdown").await.unwrap();
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        let mut prefetched = Vec::new();
        for seq in 1..=4 {
            tokio::time::advance(Duration::from_secs(1)).await;
            // Drain a little ciphertext to renew outbound progress without
            // finishing the frame; inbound progress must remain independent.
            let mut drained = [0u8; 256];
            tokio::io::AsyncReadExt::read_exact(&mut peer_read, &mut drained)
                .await
                .unwrap();
            prefetched.extend(drained);
            let header = keepalive_header(Some(&EffectRef {
                incarnation: INC_B.into(),
                seq,
            }));
            let ciphertext = peer_noise
                .encrypt_message(&encode_frame(&header, &[]).unwrap())
                .unwrap();
            write_outer_record(&mut peer_write, &ciphertext)
                .await
                .unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_millis(100), events.recv())
                    .await
                    .expect("queued bye cannot prevent inbound progress"),
                Some(SessionEvent::Keepalive { .. })
            ));
            assert!(
                !handle.is_closed(),
                "a bye must not overtake an earlier refusal frame"
            );
        }
        let mut peer_read =
            tokio::io::AsyncReadExt::chain(std::io::Cursor::new(prefetched), peer_read);
        let mut assembler = FrameAssembler::new(16 * 1024 * 1024);
        let mut frames = Vec::new();
        while frames.len() < 2 {
            let ciphertext = tokio::time::timeout(
                Duration::from_millis(200),
                read_outer_record(&mut peer_read),
            )
            .await
            .expect("ordered outbound records must progress")
            .unwrap();
            let plaintext = peer_noise.decrypt_message(&ciphertext).unwrap();
            frames.extend(assembler.feed(&plaintext).unwrap());
        }
        assert_eq!(frames[0].body, body);
        assert!(matches!(frames[0].header, FedHeader::CallFrame { .. }));
        assert!(matches!(&frames[1].header, FedHeader::Bye { code, .. } if code == "fed_shutdown"));
        assert!(
            matches!(events.recv().await, Some(SessionEvent::Closed(CloseReason::LocalBye { code })) if code == "fed_shutdown")
        );
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn fence_ends_long_pending_write_without_more_io() {
        let (mut driver, handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
        let stream = driver.stream.take().unwrap();
        driver.stream = Some(ScriptStream {
            inner: Box::new(WritePendingStream::blocked(stream.inner).0),
            script: Arc::clone(&script),
        });
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        handle
            .send(OutboundFrame {
                header_json: keepalive_header(None),
                body: Vec::new(),
            })
            .await
            .unwrap();
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(4)).await;
        script_record(
            &script,
            &mut noise,
            &encode_frame(&keepalive_header(None), &[]).unwrap(),
        );
        handle.fence();
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert_eq!(script.lock().unwrap().reads, 0);
        let mut byte = [0];
        let mut read = Box::pin(tokio::io::AsyncReadExt::read(&mut peer, &mut byte));
        assert!(
            matches!(futures_util::poll!(read.as_mut()), Poll::Ready(Ok(0))),
            "revocation must not perform the pending socket write"
        );
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::Closed(CloseReason::LocalClose { code })) if code == "fed_admission_fenced")
        );
    }

    async fn promoted_frames_progress(full_events: bool) {
        let (mut driver, handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
        let held = driver
            .catalog_credits
            .acquire(&driver.peer_catalog_slot, 1)
            .await;
        if full_events {
            for _ in 0..CHANNEL_DEPTH {
                driver
                    .events
                    .try_send(SessionEvent::RekeyDue {
                        triggered_at: Instant::now() - Duration::from_secs(1),
                    })
                    .unwrap();
            }
        }
        let threshold = driver.noise.messages_sent() + 1;
        driver.noise = driver.noise.with_rekey_after(threshold);
        let (parked, mut barrier) = tokio::sync::oneshot::channel();
        driver.parked_credit_write = Some(parked);
        script.lock().unwrap().block_writes = true;
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(
            &script,
            &mut noise,
            &encode_frame(&catalog_header(1), b"held").unwrap(),
        );
        for seq in 1..=2 {
            handle
                .send(OutboundFrame {
                    header_json: keepalive_header(Some(&EffectRef {
                        incarnation: INC_A.into(),
                        seq,
                    })),
                    body: Vec::new(),
                })
                .await
                .unwrap();
        }
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        barrier
            .try_recv()
            .expect("credit wait must own active and queued frames");
        if full_events {
            drop(held);
            assert!(futures_util::poll!(run.as_mut()).is_pending());
        }
        script.lock().unwrap().block_writes = false;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        for seq in 1..=2 {
            let mut read = Box::pin(read_outer_record(&mut peer));
            let record = match futures_util::poll!(read.as_mut()) {
                Poll::Ready(Ok(record)) => record,
                other => panic!("promoted frame needs no input/timer: {other:?}"),
            };
            assert_eq!(
                noise.decrypt_message(&record).unwrap(),
                encode_frame(
                    &keepalive_header(Some(&EffectRef {
                        incarnation: INC_A.into(),
                        seq
                    })),
                    &[]
                )
                .unwrap()
            );
        }
        if full_events {
            for _ in 0..CHANNEL_DEPTH {
                events.try_recv().unwrap();
            }
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert!(matches!(
                events.try_recv(),
                Ok(SessionEvent::CatalogFrame { .. })
            ));
            assert!(
                matches!(events.try_recv(), Ok(SessionEvent::RekeyDue { triggered_at }) if triggered_at == Instant::now())
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn audit_promoted_frame_needs_no_input_or_timer() {
        promoted_frames_progress(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn audit_full_event_channel_does_not_panic_or_stall_promotion() {
        promoted_frames_progress(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn audit_rekey_after_write_is_delivered_without_another_wake() {
        let (mut driver, handle, mut events, _peer, _noise, _script) = scripted_driver().await;
        let threshold = driver.noise.messages_sent() + 1;
        driver.noise = driver.noise.with_rekey_after(threshold);
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        handle
            .send(OutboundFrame {
                header_json: keepalive_header(None),
                body: Vec::new(),
            })
            .await
            .unwrap();
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::RekeyDue { .. })),
            "rekey staging must re-enter delivery before parking"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn audit_write_deadline_bounds_credit_wait_and_queued_bye() {
        for queued_bye in [false, true] {
            let (mut driver, handle, mut events, _peer, mut noise, script) =
                scripted_driver().await;
            let _held = driver
                .catalog_credits
                .acquire(&driver.peer_catalog_slot, 1)
                .await;
            script.lock().unwrap().block_writes = true;
            let (parked, mut barrier) = tokio::sync::oneshot::channel();
            driver.parked_credit_write = Some(parked);
            let mut run = Box::pin(driver.run());
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            script_record(
                &script,
                &mut noise,
                &encode_frame(&catalog_header(1), b"held").unwrap(),
            );
            for _ in 0..2 {
                handle
                    .send(OutboundFrame {
                        header_json: keepalive_header(None),
                        body: Vec::new(),
                    })
                    .await
                    .unwrap();
            }
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            barrier.try_recv().unwrap();
            if queued_bye {
                handle.bye("fed_shutdown").await.unwrap();
            }
            tokio::time::advance(Duration::from_millis(2999)).await;
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert!(!handle.is_closed());
            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(
                futures_util::poll!(run.as_mut()).is_ready(),
                "credit suspension must not suspend outbound progress deadline"
            );
            assert!(handle.is_closed());
            assert!(matches!(
                events.try_recv(),
                Ok(SessionEvent::Closed(CloseReason::Stale))
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn audit_authentication_rechecks_grace_after_ready_read() {
        for crossed_ms in [49, 50, 51] {
            let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
            let mut run = Box::pin(driver.run());
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            tokio::time::advance(Duration::from_secs(3)).await;
            script_record(
                &script,
                &mut noise,
                &encode_frame(&keepalive_header(None), &[]).unwrap(),
            );
            script.lock().unwrap().advance_on_drain = Some(Duration::from_millis(crossed_ms));
            let outcome = futures_util::poll!(run.as_mut());
            if crossed_ms < 50 {
                assert!(outcome.is_pending());
                assert!(!handle.is_closed());
            } else {
                assert!(
                    outcome.is_ready(),
                    "read completed across grace must not rescue"
                );
                assert!(matches!(
                    events.try_recv(),
                    Ok(SessionEvent::Closed(CloseReason::Stale))
                ));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn audit_new_frame_does_not_inherit_completed_frame_deadline() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let frame_a = encode_frame(
            &call_header(INC_B, 1, "stub", None, None, None, 300_000),
            &[b'a'; 100],
        )
        .unwrap();
        let frame_b = encode_frame(
            &call_header(INC_B, 2, "stub", None, None, None, 300_000),
            &[b'b'; 100],
        )
        .unwrap();
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(&script, &mut noise, &frame_a[..frame_a.len() - 30]);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        for _ in 0..29 {
            tokio::time::advance(Duration::from_secs(2)).await;
            script_record(&script, &mut noise, b"a");
            assert!(futures_util::poll!(run.as_mut()).is_pending());
        }
        let mut boundary = vec![b'a'];
        boundary.extend(&frame_b[..frame_b.len() - 100]);
        script_record(&script, &mut noise, &boundary);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::Frame(frame)) if frame.body == vec![b'a'; 100])
        );
        for _ in 0..29 {
            tokio::time::advance(Duration::from_secs(2)).await;
            script_record(&script, &mut noise, b"b");
            assert!(
                futures_util::poll!(run.as_mut()).is_pending(),
                "frame B gets its own 60s budget"
            );
            assert!(!handle.is_closed());
        }
        tokio::time::advance(Duration::from_millis(1999)).await;
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Violation { .. }))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn audit_terminal_before_peer_bye_survives_full_event_queue() {
        let (driver, handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
        for _ in 0..CHANNEL_DEPTH {
            driver
                .events
                .try_send(SessionEvent::RekeyDue {
                    triggered_at: Instant::now(),
                })
                .unwrap();
        }
        let mut plaintext = encode_frame(
            &call_frame_header(INC_B, 1, "error", false, true, true),
            &[],
        )
        .unwrap();
        plaintext.extend(encode_frame(&bye_header("fed_shutdown", ""), &[]).unwrap());
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(&script, &mut noise, &plaintext);
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        assert!(handle.is_closed());
        let mut byte = [0];
        let mut eof = Box::pin(tokio::io::AsyncReadExt::read(&mut peer, &mut byte));
        assert!(
            matches!(futures_util::poll!(eof.as_mut()), Poll::Ready(Ok(0))),
            "terminal event delivery cannot retain the transport"
        );
        for _ in 0..CHANNEL_DEPTH {
            events.try_recv().unwrap();
        }
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::Frame(frame)) if matches!(frame.header, FedHeader::CallFrame { .. }))
        );
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::Closed(CloseReason::PeerBye { code })) if code == "fed_shutdown")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn audit_last_handle_drop_wakes_parked_credit_write() {
        let (mut driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let _held = driver
            .catalog_credits
            .acquire(&driver.peer_catalog_slot, 1)
            .await;
        script.lock().unwrap().block_writes = true;
        script_record(
            &script,
            &mut noise,
            &encode_frame(&catalog_header(1), b"held").unwrap(),
        );
        for _ in 0..2 {
            handle
                .send(OutboundFrame {
                    header_json: keepalive_header(None),
                    body: Vec::new(),
                })
                .await
                .unwrap();
        }
        let (parked, barrier) = tokio::sync::oneshot::channel();
        driver.parked_credit_write = Some(parked);
        let task = tokio::spawn(driver.run());
        barrier.await.unwrap();
        // The close finishes the parked write before its bye, so the stream must
        // accept bytes again. Unblocking it registers no wake-up: only the
        // dropped handle can wake the parked driver.
        script.lock().unwrap().block_writes = false;
        drop(handle);
        let event = tokio::time::timeout(Duration::from_millis(100), events.recv()).await.expect("last handle must wake the parked select, without a write timer or explicit driver poll");
        assert!(
            matches!(event, Some(SessionEvent::Closed(CloseReason::LocalBye { code })) if code == "fed_shutdown")
        );
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn audit_flush_progress_renews_next_record_write_deadline() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        let _held = driver
            .catalog_credits
            .acquire(&driver.peer_catalog_slot, 1)
            .await;
        script.lock().unwrap().block_flush = true;
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        script_record(
            &script,
            &mut noise,
            &encode_frame(&catalog_header(1), b"held").unwrap(),
        );
        handle
            .send(OutboundFrame {
                header_json: call_header(INC_A, 1, "stub", None, None, None, 300_000),
                body: vec![b'x'; MAX_PLAINTEXT + 100],
            })
            .await
            .unwrap();
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        {
            let mut state = script.lock().unwrap();
            state.block_flush = false;
            state.block_writes = true;
        }
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(2999)).await;
        assert!(
            futures_util::poll!(run.as_mut()).is_pending(),
            "flush completion renews the progress clock before the next record"
        );
        assert!(!handle.is_closed());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(futures_util::poll!(run.as_mut()).is_ready());
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Stale))
        ));
    }

    /// Establish two Noise-connected peers over a duplex pipe and run hello.
    async fn establish_pair(
        carrier: CarrierKind,
    ) -> (
        (TestStream, NoiseSession, NegotiatedSession),
        (TestStream, NoiseSession, NegotiatedSession),
    ) {
        establish_pair_with_params(carrier, params("alice", INC_A), params("bob", INC_B)).await
    }

    async fn establish_pair_with_params(
        carrier: CarrierKind,
        pa: HelloParams,
        pb: HelloParams,
    ) -> (
        (TestStream, NoiseSession, NegotiatedSession),
        (TestStream, NoiseSession, NegotiatedSession),
    ) {
        establish_pair_with_capacity(carrier, pa, pb, 1 << 20).await
    }

    async fn establish_pair_with_capacity(
        carrier: CarrierKind,
        pa: HelloParams,
        pb: HelloParams,
        capacity: usize,
    ) -> (
        (TestStream, NoiseSession, NegotiatedSession),
        (TestStream, NoiseSession, NegotiatedSession),
    ) {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        match carrier {
            CarrierKind::Tcp => {
                let (mut a, mut b) = tokio::io::duplex(capacity);
                let bob_pub = bob.public();
                let pinned = [alice.public()];
                let (na, nb) = tokio::join!(
                    initiate(&mut a, std::sync::Arc::new(alice.clone()), bob_pub),
                    respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned),
                );
                let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
                let (ra, rb) = tokio::join!(
                    exchange_hello(&mut a, &mut na, &pa),
                    exchange_hello(&mut b, &mut nb, &pb),
                );
                (
                    (Box::new(a), na, ra.unwrap()),
                    (Box::new(b), nb, rb.unwrap()),
                )
            }
            CarrierKind::Ws => {
                let (raw_a, raw_b) = tokio::io::duplex(1 << 20);
                let mut a = WsCarrier::new(
                    WebSocketStream::from_raw_socket(raw_a, Role::Client, None).await,
                );
                let mut b = WsCarrier::new(
                    WebSocketStream::from_raw_socket(raw_b, Role::Server, None).await,
                );
                let bob_pub = bob.public();
                let pinned = [alice.public()];
                let (na, nb) = tokio::join!(
                    initiate(&mut a, std::sync::Arc::new(alice.clone()), bob_pub),
                    respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned),
                );
                let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
                let (ra, rb) = tokio::join!(
                    exchange_hello(&mut a, &mut na, &pa),
                    exchange_hello(&mut b, &mut nb, &pb),
                );
                (
                    (Box::new(a), na, ra.unwrap()),
                    (Box::new(b), nb, rb.unwrap()),
                )
            }
        }
    }

    async fn catalog_credit_receiver(
        pool: CatalogCreditPool,
    ) -> (
        TestStream,
        NoiseSession,
        mpsc::Receiver<SessionEvent>,
        SessionHandle,
        tokio::task::JoinHandle<()>,
    ) {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut receiver_stream, mut sender_stream) = tokio::io::duplex(32 * 1024);
        let bob_public = bob.public();
        let pinned = [alice.public()];
        let (receiver_noise, sender_noise) = tokio::join!(
            initiate(
                &mut receiver_stream,
                std::sync::Arc::new(alice.clone()),
                bob_public
            ),
            respond(
                &mut sender_stream,
                std::sync::Arc::new(bob.clone()),
                &pinned
            ),
        );
        let (mut receiver_noise, mut sender_noise) =
            (receiver_noise.unwrap(), sender_noise.unwrap());
        let receiver_params = params("alice", INC_A);
        let sender_params = params("bob", INC_B);
        let (receiver_view, sender_view) = tokio::join!(
            exchange_hello(&mut receiver_stream, &mut receiver_noise, &receiver_params,),
            exchange_hello(&mut sender_stream, &mut sender_noise, &sender_params),
        );
        let receiver_view = receiver_view.unwrap();
        sender_view.unwrap();
        let (driver, handle, events) = SessionDriver::new_with_catalog_credit_pool(
            Box::new(receiver_stream),
            receiver_noise,
            receiver_view,
            receiver_params,
            pool,
        );
        let driver_task = tokio::spawn(driver.run());
        (
            Box::new(sender_stream),
            sender_noise,
            events,
            handle,
            driver_task,
        )
    }

    async fn send_test_frame(
        stream: &mut TestStream,
        noise: &mut NoiseSession,
        header: &[u8],
        body: &[u8],
    ) -> Result<(), TransportError> {
        noise
            .send_all(stream, &encode_frame(header, body).unwrap())
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn catalog_credit_blocks_second_body_per_peer_until_first_is_released() {
        let (mut stream, mut noise, mut events, _handle, driver_task) =
            catalog_credit_receiver(CatalogCreditPool::default()).await;
        send_test_frame(&mut stream, &mut noise, &catalog_header(1), b"first")
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("first catalog did not reach the event queue")
            .expect("session closed before the first catalog");
        assert!(matches!(
            &first,
            SessionEvent::CatalogFrame {
                frame: FedFrame {
                    header: FedHeader::Catalog { generation: 1 },
                    ..
                },
                ..
            }
        ));

        let second_body = vec![b'x'; MAX_CATALOG_BODY_BYTES as usize];
        let blocked = tokio::time::timeout(
            Duration::from_millis(200),
            send_test_frame(&mut stream, &mut noise, &catalog_header(2), &second_body),
        )
        .await;
        assert!(
            blocked.is_err(),
            "the sender completed a second catalog while the first retained per-peer credit"
        );
        tokio::time::advance(Duration::from_millis(20)).await;
        tokio::task::yield_now().await;
        assert!(
            matches!(
                events.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "the second catalog was queued before the first was released"
        );

        drop(first);
        driver_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn catalog_credit_byte_budget_backpressures_later_peers() {
        let pool = CatalogCreditPool::new(MAX_CATALOG_BODY_BYTES as usize);
        let (mut stream_a, mut noise_a, mut events_a, _handle_a, task_a) =
            catalog_credit_receiver(pool.clone()).await;
        let (mut stream_b, mut noise_b, mut events_b, _handle_b, task_b) =
            catalog_credit_receiver(pool.clone()).await;
        let (mut stream_c, mut noise_c, mut events_c, _handle_c, task_c) =
            catalog_credit_receiver(pool).await;
        let first_len = 600 * 1024;
        let second_len = MAX_CATALOG_BODY_BYTES as usize - first_len;

        send_test_frame(
            &mut stream_a,
            &mut noise_a,
            &catalog_header(1),
            &vec![b'a'; first_len],
        )
        .await
        .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), events_a.recv())
            .await
            .expect("first peer did not consume its byte credit")
            .expect("first peer closed unexpectedly");
        assert!(matches!(&first, SessionEvent::CatalogFrame { .. }));

        send_test_frame(
            &mut stream_b,
            &mut noise_b,
            &catalog_header(2),
            &vec![b'b'; second_len],
        )
        .await
        .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), events_b.recv())
            .await
            .expect("second peer did not use the remaining byte credit")
            .expect("second peer closed unexpectedly");
        assert!(matches!(&second, SessionEvent::CatalogFrame { .. }));

        let third_body = vec![b'c'; MAX_CATALOG_BODY_BYTES as usize];
        let blocked = tokio::time::timeout(
            Duration::from_millis(200),
            send_test_frame(&mut stream_c, &mut noise_c, &catalog_header(3), &third_body),
        )
        .await;
        assert!(
            blocked.is_err(),
            "a later peer sent beyond the process-wide catalog byte budget"
        );
        tokio::time::advance(Duration::from_millis(20)).await;
        tokio::task::yield_now().await;
        assert!(
            matches!(
                events_c.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "a catalog beyond the process-wide byte budget was queued"
        );

        drop((first, second));
        task_a.abort();
        task_b.abort();
        task_c.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn catalog_credit_exhaustion_does_not_gate_calls_or_terminals() {
        let pool = CatalogCreditPool::new(MAX_CATALOG_BODY_BYTES as usize);
        let (
            mut catalog_stream,
            mut catalog_noise,
            mut catalog_events,
            _catalog_handle,
            catalog_task,
        ) = catalog_credit_receiver(pool.clone()).await;
        let (mut call_stream, mut call_noise, mut call_events, _call_handle, call_task) =
            catalog_credit_receiver(pool).await;
        let catalog_body = vec![b'c'; MAX_CATALOG_BODY_BYTES as usize];
        send_test_frame(
            &mut catalog_stream,
            &mut catalog_noise,
            &catalog_header(1),
            &catalog_body,
        )
        .await
        .unwrap();
        let catalog = tokio::time::timeout(Duration::from_secs(2), catalog_events.recv())
            .await
            .expect("catalog did not consume the process byte budget")
            .expect("catalog peer closed unexpectedly");
        assert!(matches!(&catalog, SessionEvent::CatalogFrame { .. }));

        let call_body = vec![b'q'; MAX_CATALOG_BODY_BYTES as usize];
        tokio::time::timeout(
            Duration::from_secs(2),
            send_test_frame(
                &mut call_stream,
                &mut call_noise,
                &call_header(INC_B, 7, "stub", None, None, None, 300_000),
                &call_body,
            ),
        )
        .await
        .expect("call transport was gated by catalog credit")
        .unwrap();
        let call = tokio::time::timeout(Duration::from_secs(2), call_events.recv())
            .await
            .expect("call did not reach the composition queue")
            .expect("call peer closed unexpectedly");
        assert!(matches!(
            call,
            SessionEvent::Frame(FedFrame {
                header: FedHeader::Call { .. },
                ..
            })
        ));

        tokio::time::timeout(
            Duration::from_secs(2),
            send_test_frame(
                &mut call_stream,
                &mut call_noise,
                &call_frame_header(INC_B, 7, "response", false, true, false),
                b"terminal",
            ),
        )
        .await
        .expect("terminal transport was gated by catalog credit")
        .unwrap();
        let terminal = tokio::time::timeout(Duration::from_secs(2), call_events.recv())
            .await
            .expect("terminal did not reach the composition queue")
            .expect("call peer closed before its terminal");
        assert!(matches!(
            terminal,
            SessionEvent::Frame(FedFrame {
                header: FedHeader::CallFrame { .. },
                ..
            })
        ));

        drop(catalog);
        catalog_task.abort();
        call_task.abort();
    }

    #[tokio::test]
    async fn hello_negotiates_symmetrically() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((_, _, ra), (_, _, rb)) = establish_pair(carrier).await;
            assert_eq!(ra.version, 1);
            assert_eq!(rb.version, 1);
            assert_eq!(ra.peer_incarnation, INC_B);
            assert_eq!(rb.peer_incarnation, INC_A);
            assert_eq!(ra.peer_ledger_epoch, EPOCH_B);
            assert_eq!(rb.peer_ledger_epoch, EPOCH_A);
            assert_eq!(ra.peer_max_body_bytes, 16 * 1024 * 1024);
        }
    }

    #[tokio::test]
    async fn hello_without_ledger_epoch_fails_negotiation_as_a_schema_violation() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let bob_pub = bob.public();
        let pinned = [alice.public()];
        let (na, nb) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(alice.clone()), bob_pub),
            respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned),
        );
        let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
        let malformed = encode_frame(br#"{"type":"hello","versions":[1],"features":[],"max_body_bytes":16777216,"max_in_flight":64,"keepalive_interval_ms":1000,"incarnation":"9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e"}"#,
        &[],).unwrap();

        let ours = params("alice", INC_A);
        let (result, sent) = tokio::join!(
            exchange_hello(&mut a, &mut na, &ours),
            send_plaintext(&mut b, &mut nb, &malformed),
        );
        sent.unwrap();
        assert!(matches!(
            result,
            Err(HelloError::Protocol { what: ref message, .. })
                if message.contains("missing required field 'ledger_epoch'")
        ));
    }

    #[tokio::test]
    async fn hello_exchanges_connection_attempt_ids() {
        let mut alice = params("alice", INC_A);
        alice.connection_attempt_id = Some("0000000000000000000000000000000a".to_string());
        let mut bob = params("bob", INC_B);
        bob.connection_attempt_id = Some("0000000000000000000000000000000b".to_string());

        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((_, _, alice_view), (_, _, bob_view)) =
                establish_pair_with_params(carrier, alice.clone(), bob.clone()).await;
            assert_eq!(
                alice_view.peer_connection_attempt_id.as_deref(),
                Some("0000000000000000000000000000000b")
            );
            assert_eq!(
                bob_view.peer_connection_attempt_id.as_deref(),
                Some("0000000000000000000000000000000a")
            );
        }
    }

    #[tokio::test]
    async fn hello_feature_helpers_follow_the_effects_matrix() {
        for (alice_effects, bob_effects) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let alice_features = if alice_effects {
                vec![FEATURE_EFFECTS_V1, "future-a"]
            } else {
                vec!["future-a"]
            };
            let bob_features = if bob_effects {
                vec![FEATURE_EFFECTS_V1, "future-b"]
            } else {
                vec!["future-b"]
            };
            for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
                let ((_, _, ra), (_, _, rb)) = establish_pair_with_params(
                    carrier,
                    params_with_features("alice", INC_A, &alice_features),
                    params_with_features("bob", INC_B, &bob_features),
                )
                .await;
                assert_eq!(ra.peer_supports_effects(), bob_effects);
                assert_eq!(rb.peer_supports_effects(), alice_effects);
                assert!(!ra.peer_supports_mgmt());
                assert!(!rb.peer_supports_mgmt());
            }
        }
    }

    #[tokio::test]
    async fn effects_v2_requires_both_features_in_both_hellos() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            for peer_features in [
                vec![FEATURE_EFFECTS_V2],
                vec![FEATURE_EFFECTS_V1],
                vec![FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2],
            ] {
                let ((_, _, ours), (_, _, theirs)) = establish_pair_with_params(
                    carrier,
                    params_with_features("alice", INC_A, &[FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]),
                    params_with_features("bob", INC_B, &peer_features),
                )
                .await;
                let both = peer_features.len() == 2;
                assert_eq!(
                    ours.peer_supports_effects(),
                    peer_features.contains(&FEATURE_EFFECTS_V1)
                );
                assert_eq!(ours.peer_supports_effects_v2(), both);
                assert_eq!(theirs.peer_supports_effects_v2(), both);
                assert_eq!(
                    ours.peer_features
                        .iter()
                        .any(|feature| feature == FEATURE_EFFECTS_V2),
                    both
                );
                assert_eq!(
                    theirs
                        .peer_features
                        .iter()
                        .any(|feature| feature == FEATURE_EFFECTS_V2),
                    both
                );
            }
            let ((_, _, ours), (_, _, theirs)) = establish_pair_with_params(
                carrier,
                params_with_features("alice", INC_A, &[FEATURE_EFFECTS_V1]),
                params_with_features("bob", INC_B, &[FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]),
            )
            .await;
            assert!(!ours.peer_supports_effects_v2());
            assert!(!theirs.peer_supports_effects_v2());
        }
    }

    /// framed-calls-v1 counts only when both hellos list it beside mgmt-v1; a
    /// one-sided advertisement, or one without mgmt-v1, is dropped from the
    /// negotiated features, so a framed call on that session is a violation.
    #[tokio::test]
    async fn framed_calls_v1_requires_the_feature_and_mgmt_in_both_hellos() {
        let both = [FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1];
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            for (peer_features, negotiated) in [
                (vec![FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1], true),
                (vec![FEATURE_FRAMED_CALLS_V1], false),
                (vec![FEATURE_MGMT_V1], false),
            ] {
                let ((_, _, ours), (_, _, theirs)) = establish_pair_with_params(
                    carrier,
                    params_with_features("alice", INC_A, &both),
                    params_with_features("bob", INC_B, &peer_features),
                )
                .await;
                assert_eq!(
                    ours.peer_supports_framed_calls(),
                    negotiated,
                    "{peer_features:?}"
                );
                assert_eq!(
                    theirs.peer_supports_framed_calls(),
                    negotiated,
                    "{peer_features:?}"
                );
                assert_eq!(
                    ours.peer_features
                        .iter()
                        .any(|feature| feature == FEATURE_FRAMED_CALLS_V1),
                    negotiated,
                    "{peer_features:?}"
                );
            }
            // Our hello without the feature: the peer's advertisement is dropped.
            let ((_, _, ours), (_, _, theirs)) = establish_pair_with_params(
                carrier,
                params_with_features("alice", INC_A, &[FEATURE_MGMT_V1]),
                params_with_features("bob", INC_B, &both),
            )
            .await;
            assert!(!ours.peer_supports_framed_calls());
            assert!(!theirs.peer_supports_framed_calls());
        }
    }

    /// New feature advertisements leave an older peer's negotiated features
    /// unchanged. The subscription serving cap is the only new hello field.
    #[tokio::test]
    async fn supported_features_leave_a_v1_only_peer_unchanged() {
        assert!(SUPPORTED_FEATURES.contains(&FEATURE_EFFECTS_V2));
        let before_v2 = [FEATURE_MGMT_V1, FEATURE_EFFECTS_V1];
        let ours = params_with_features("alice", INC_A, SUPPORTED_FEATURES);
        let legacy = params_with_features("alice", INC_A, &before_v2);
        let announce = HelloAnnouncement::default();
        let mut ours_json: serde_json::Value =
            serde_json::from_slice(&encode_hello(&ours, &announce)).unwrap();
        let mut legacy_json: serde_json::Value =
            serde_json::from_slice(&encode_hello(&legacy, &announce)).unwrap();
        assert_eq!(
            ours_json["features"],
            serde_json::json!([
                FEATURE_MGMT_V1,
                FEATURE_EFFECTS_V1,
                FEATURE_EFFECTS_V2,
                FEATURE_SUBSCRIBE_V1,
                FEATURE_FRAMED_CALLS_V1,
                FEATURE_ECHO_V1
            ])
        );
        assert_eq!(ours_json["max_subscriptions"], 16);
        assert!(legacy_json.get("max_subscriptions").is_none());
        ours_json
            .as_object_mut()
            .unwrap()
            .remove("max_subscriptions");
        ours_json.as_object_mut().unwrap().remove("features");
        legacy_json.as_object_mut().unwrap().remove("features");
        assert_eq!(ours_json, legacy_json);

        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((_, _, ours), (_, _, theirs)) = establish_pair_with_params(
                carrier,
                params_with_features("alice", INC_A, SUPPORTED_FEATURES),
                params_with_features("bob", INC_B, &before_v2),
            )
            .await;
            // The older peer's view of us: effects-v2 is filtered out because
            // its own hello did not list it, leaving the pre-v2 feature set.
            assert_eq!(theirs.peer_features, before_v2);
            assert!(theirs.peer_supports_effects());
            assert!(!theirs.peer_supports_effects_v2());
            // Our view of the older peer: effects-v1 only.
            assert_eq!(ours.peer_features, before_v2);
            assert!(ours.peer_supports_effects());
            assert!(!ours.peer_supports_effects_v2());
        }
    }

    #[tokio::test]
    async fn hello_helpers_detect_mgmt_and_ignore_unknown_features() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((_, _, ra), (_, _, rb)) = establish_pair_with_params(
                carrier,
                params_with_features("alice", INC_A, &[FEATURE_MGMT_V1, "future-a"]),
                params_with_features("bob", INC_B, &["future-b"]),
            )
            .await;

            assert!(!ra.peer_supports_mgmt());
            assert!(!ra.peer_supports_effects());
            assert!(rb.peer_supports_mgmt());
            assert!(!rb.peer_supports_effects());
            assert!(rb
                .peer_features
                .iter()
                .any(|feature| feature == FEATURE_MGMT_V1));
        }
    }

    #[test]
    fn streamed_frame_chunks_match_contiguous_encoding_at_every_boundary() {
        let cases = [
            (0, 0),
            (3, 5),
            (31, MAX_PLAINTEXT - 8 - 31),
            (31, MAX_PLAINTEXT),
            (31, MAX_PLAINTEXT + 1),
            (MAX_PLAINTEXT - 7, 17),
            (MAX_PLAINTEXT - 4, 17),
            (127, MAX_PLAINTEXT * 3 + 23),
            (211, 1024 * 1024),
        ];

        for (header_len, body_len) in cases {
            let header = (0..header_len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            let body = (0..body_len)
                .map(|i| ((i + 37) % 251) as u8)
                .collect::<Vec<_>>();
            let chunks = planned_frame_chunks(&header, &body);
            let streamed = chunks.concat();
            let contiguous = encode_frame(&header, &body).unwrap();

            assert_eq!(streamed, contiguous, "header={header_len}, body={body_len}");
            assert!(chunks.iter().all(|chunk| chunk.len() <= MAX_PLAINTEXT));
            assert!(chunks
                .iter()
                .take(chunks.len().saturating_sub(1))
                .all(|chunk| chunk.len() == MAX_PLAINTEXT));
            assert_eq!(&streamed[..4], &(header_len as u32).to_le_bytes());
            let body_len_offset = 4 + header_len;
            assert_eq!(
                &streamed[body_len_offset..body_len_offset + 4],
                &(body_len as u32).to_le_bytes()
            );
            assert_eq!(&streamed[body_len_offset + 4..], body);
        }
    }

    #[tokio::test]
    async fn frames_flow_between_two_drivers() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (da, ha, mut ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            let (db, hb, mut eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(da.run());
            tokio::spawn(db.run());

            // Alice sends a call; Bob receives it typed.
            ha.send(OutboundFrame {
                header_json: call_header(INC_A, 1, "stub", None, None, None, 300_000),
                body: br#"{"name":"stub_echo","arguments":{}}"#.to_vec(),
            })
            .await
            .unwrap();

            let evt = eb.recv().await.unwrap();
            match evt {
                SessionEvent::Frame(frame) => {
                    let FedHeader::Call {
                        effect,
                        module,
                        deadline_ms,
                        ..
                    } = frame.header
                    else {
                        panic!("expected call, got {frame:?}");
                    };
                    assert_eq!(effect.incarnation, INC_A);
                    assert_eq!(effect.seq, 1);
                    assert_eq!(module, "stub");
                    assert_eq!(deadline_ms, 300_000);
                    assert_eq!(frame.body, br#"{"name":"stub_echo","arguments":{}}"#);
                }
                other => panic!("expected frame, got {other:?}"),
            }

            // Bob replies with a call_frame; Alice receives it.
            hb.send(OutboundFrame {
                header_json: call_frame_header(INC_A, 1, "response", false, true, false),
                body: b"result".to_vec(),
            })
            .await
            .unwrap();
            match ea.recv().await.unwrap() {
                SessionEvent::Frame(frame) => {
                    assert!(matches!(frame.header, FedHeader::CallFrame { .. }));
                    assert_eq!(frame.body, b"result");
                }
                other => panic!("expected frame, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn multi_chunk_body_flows_between_session_drivers() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (da, ha, _ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            let (db, _hb, mut eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(da.run());
            tokio::spawn(db.run());

            let body = (0..MAX_PLAINTEXT * 2 + 97)
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>();
            ha.send(OutboundFrame {
                header_json: call_header(INC_A, 7, "stub", None, None, None, 300_000),
                body: body.clone(),
            })
            .await
            .unwrap();

            match eb.recv().await.unwrap() {
                SessionEvent::Frame(frame) => {
                    let FedHeader::Call { effect, module, .. } = frame.header else {
                        panic!("expected call, got {frame:?}");
                    };
                    assert_eq!(effect.seq, 7);
                    assert_eq!(module, "stub");
                    assert_eq!(frame.body, body);
                }
                other => panic!("expected frame, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn hello_and_bye_encrypt_directly_into_outer_record_buffer() {
        let ((_, mut sender, _), (_, mut receiver, _)) = establish_pair(CarrierKind::Tcp).await;
        let hello = encode_hello(&params("alice", INC_A), &HelloAnnouncement::default());
        let bye = encode_frame(&bye_header("fed_shutdown", "shutting down"), &[]).unwrap();
        for plaintext in [hello, bye] {
            let mut legacy_wire = Vec::new();
            let ciphertext = sender.encrypt_message(&plaintext).unwrap();
            write_outer_record(&mut legacy_wire, &ciphertext)
                .await
                .unwrap();
            let legacy_plaintext = receiver.decrypt_message(&legacy_wire[4..]).unwrap();

            let mut direct_wire = Vec::new();
            send_plaintext(&mut direct_wire, &mut sender, &plaintext)
                .await
                .unwrap();
            assert_eq!(
                direct_wire.len(),
                legacy_wire.len(),
                "outer record framing changed"
            );
            assert_eq!(
                &direct_wire[..4],
                &legacy_wire[..4],
                "outer record length prefix changed"
            );
            assert_eq!(
                u32::from_le_bytes(direct_wire[..4].try_into().unwrap()) as usize,
                direct_wire.len() - 4
            );
            let direct_plaintext = receiver.decrypt_message(&direct_wire[4..]).unwrap();
            assert_eq!(direct_plaintext, legacy_plaintext);
            assert_eq!(direct_plaintext, plaintext);
        }
    }

    #[tokio::test]
    async fn three_record_frame_reuses_inbound_buffers_and_assembles_identically() {
        let ((_, mut alice_noise, alice_view), (_, mut bob_noise, _)) =
            establish_pair(CarrierKind::Tcp).await;
        let header = call_header(INC_B, 17, "stub", None, None, None, 300_000);
        let body = (0..MAX_PLAINTEXT * 2 + 97)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let chunks = planned_frame_chunks(&header, &body);
        assert_eq!(chunks.len(), 3);
        let mut wire = Vec::new();
        let mut legacy_wire = Vec::new();
        let starting_messages = bob_noise.messages_sent();
        let mut outbound_record = Vec::with_capacity(4 + MAX_NOISE_MESSAGE);
        let outbound_ptr = outbound_record.as_ptr();
        for (index, chunk) in chunks.into_iter().enumerate() {
            bob_noise
                .encrypt_outer_record_into(&chunk, &mut outbound_record)
                .unwrap();
            write_outer_record(&mut legacy_wire, &outbound_record[4..])
                .await
                .unwrap();
            wire.extend_from_slice(&outbound_record);
            assert_eq!(outbound_record.as_ptr(), outbound_ptr);
            assert_eq!(
                bob_noise.messages_sent(),
                starting_messages + (index + 1) as u64
            );
        }
        assert_eq!(wire, legacy_wire);

        let mut reader = wire.as_slice();
        let mut record_reader = OuterRecordReadState::new();
        let mut plaintext = Vec::new();
        let mut assembler = FrameAssembler::new(alice_view.peer_max_body_bytes as usize);
        let mut frames = Vec::new();
        let mut stable_capacities = None;
        for _ in 0..3 {
            record_reader.read_next(&mut reader).await.unwrap();
            alice_noise
                .decrypt_message_into(record_reader.ciphertext(), &mut plaintext)
                .unwrap();
            let capacities = (record_reader.ciphertext_capacity(), plaintext.capacity());
            if let Some(expected) = stable_capacities {
                assert_eq!(capacities, expected);
            } else {
                stable_capacities = Some(capacities);
            }
            record_reader.finish_record();
            frames.extend(assembler.feed(&plaintext).unwrap());
        }

        assert_eq!(frames.len(), 1);
        assert_eq!(frames.remove(0).body, body);
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_cancellation_preserves_a_partial_tcp_record() {
        let mut alice = params("alice", INC_A);
        alice.keepalive_interval_ms = 1_000;
        let mut bob = params("bob", INC_B);
        bob.keepalive_interval_ms = 1_000;
        let ((alice_stream, alice_noise, alice_view), (mut bob_stream, mut bob_noise, _)) =
            establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;

        let body = br#"{"name":"stub_echo","arguments":{"partial":true}}"#.to_vec();
        let frame = encode_frame(
            &call_header(INC_B, 23, "stub", None, None, None, 300_000),
            &body,
        )
        .unwrap();
        let ciphertext = bob_noise.encrypt_message(&frame).unwrap();
        let split = ciphertext.len() / 2;
        let consumed_target = 4 + split;
        let (alice_stream, consumed) = ReadProgressStream::new(alice_stream, consumed_target);
        let (driver, _handle, mut events) =
            SessionDriver::new(alice_stream, alice_noise, alice_view, alice);
        let driver_task = tokio::spawn(driver.run());

        bob_stream
            .write_all(&(ciphertext.len() as u32).to_le_bytes())
            .await
            .unwrap();
        bob_stream.write_all(&ciphertext[..split]).await.unwrap();
        consumed
            .await
            .expect("driver consumed the gated record prefix");

        tokio::time::advance(Duration::from_secs(2)).await;
        let mut keepalive = Vec::new();
        noise_recv(&mut bob_stream, &mut bob_noise, &mut keepalive)
            .await
            .unwrap();
        assert_eq!(
            keepalive,
            encode_frame(br#"{"type":"keepalive"}"#, &[]).unwrap()
        );

        bob_stream.write_all(&ciphertext[split..]).await.unwrap();
        bob_stream.shutdown().await.unwrap();

        match events.recv().await.unwrap() {
            SessionEvent::Frame(received) => assert_eq!(received.body, body),
            other => panic!("expected frame before closure, got {other:?}"),
        }
        assert!(matches!(events.recv().await, Some(SessionEvent::Closed(_))));
        driver_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn rekey_message_threshold_notifies_both_roles_once_without_closing() {
        for initiator in [true, false] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(CarrierKind::Tcp).await;
            let (stream, noise, negotiated, peer) = if initiator {
                (sa, na, ra, (sb, nb, rb))
            } else {
                (sb, nb, rb, (sa, na, ra))
            };
            let rekey_after = noise.messages_sent() + 1;
            let noise = noise.with_rekey_after(rekey_after);
            let ours = if initiator {
                params("alice", INC_A)
            } else {
                params("bob", INC_B)
            };
            let (driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, ours);
            let task = tokio::spawn(driver.run());
            let _peer = peer;
            handle
                .send(OutboundFrame {
                    header_json: keepalive_header(None),
                    body: Vec::new(),
                })
                .await
                .unwrap();
            assert!(matches!(
                events.recv().await,
                Some(SessionEvent::RekeyDue { .. })
            ));
            assert!(!handle.is_closed());
            handle
                .send(OutboundFrame {
                    header_json: keepalive_header(None),
                    body: Vec::new(),
                })
                .await
                .unwrap();
            tokio::task::yield_now().await;
            assert!(events.try_recv().is_err(), "rekey notice must be one-shot");
            handle.bye("fed_rekey").await.unwrap();
            assert!(matches!(
                events.recv().await,
                Some(SessionEvent::Closed(CloseReason::LocalBye { .. }))
            ));
            task.await.unwrap();
        }
    }

    /// A `RekeyTrigger` request starts the same one-shot rotation notice as
    /// the driver's own triggers, on either role, and a second request (or
    /// the driver's own trigger afterwards) raises no second one. Once the
    /// driver has stopped, the trigger reports it.
    #[tokio::test(start_paused = true)]
    async fn requested_rekey_notifies_once_and_the_trigger_dies_with_the_driver() {
        for initiator in [true, false] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(CarrierKind::Tcp).await;
            let (stream, noise, negotiated, peer) = if initiator {
                (sa, na, ra, (sb, nb, rb))
            } else {
                (sb, nb, rb, (sa, na, ra))
            };
            let ours = if initiator {
                params("alice", INC_A)
            } else {
                params("bob", INC_B)
            };
            let (driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, ours);
            let trigger = driver.rekey_trigger();
            let task = tokio::spawn(driver.run());
            let _peer = peer;
            assert!(trigger.is_live());
            assert!(trigger.request());
            assert!(matches!(
                events.recv().await,
                Some(SessionEvent::RekeyDue { .. })
            ));
            assert!(!handle.is_closed(), "a rekey request does not close");
            assert!(trigger.request());
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert!(events.try_recv().is_err(), "rekey notice must be one-shot");
            handle.bye("fed_rekey").await.unwrap();
            assert!(matches!(
                events.recv().await,
                Some(SessionEvent::Closed(CloseReason::LocalBye { .. }))
            ));
            task.await.unwrap();
            assert!(!trigger.is_live());
            assert!(!trigger.request());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rekey_notice_deadline_stays_anchored_while_event_delivery_is_backpressured() {
        let ((stream, noise, negotiated), (mut peer_stream, mut peer_noise, _)) =
            establish_pair(CarrierKind::Tcp).await;
        let rekey_after = noise.messages_sent() + 1;
        let (driver, handle, mut events) = SessionDriver::new(
            stream,
            noise.with_rekey_after(rekey_after),
            negotiated,
            params("alice", INC_A),
        );
        for _ in 0..CHANNEL_DEPTH {
            driver
                .events
                .try_send(SessionEvent::Keepalive {
                    confirmed_watermark: Some(EffectRef {
                        incarnation: INC_A.to_string(),
                        seq: 1,
                    }),
                    confirmed_effects: None,
                })
                .unwrap();
        }
        let task = tokio::spawn(driver.run());
        let started = Instant::now();
        handle
            .send(OutboundFrame {
                header_json: keepalive_header(None),
                body: Vec::new(),
            })
            .await
            .unwrap();
        let mut received = Vec::new();
        noise_recv(&mut peer_stream, &mut peer_noise, &mut received)
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(500)).await;
        for _ in 0..CHANNEL_DEPTH {
            assert!(matches!(
                events.recv().await,
                Some(SessionEvent::Keepalive { .. })
            ));
        }
        let triggered_at = match events.recv().await {
            Some(SessionEvent::RekeyDue { triggered_at }) => triggered_at,
            other => panic!("expected rekey notice after backlog, got {other:?}"),
        };
        let budget = Duration::from_secs(2);
        assert!(
            triggered_at + budget <= started + budget + Duration::from_millis(100),
            "drain deadline must start at trigger, not delayed delivery"
        );
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_keepalive_crossing_rekey_threshold_notifies_once() {
        let ((sa, na, ra), peer) = establish_pair(CarrierKind::Tcp).await;
        let rekey_after = na.messages_sent() + 1;
        let (driver, handle, mut events) = SessionDriver::new(
            sa,
            na.with_rekey_after(rekey_after),
            ra,
            params("alice", INC_A),
        );
        let task = tokio::spawn(driver.run());
        let _peer = peer;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            events.recv().await,
            Some(SessionEvent::RekeyDue { .. })
        ));
        assert!(!handle.is_closed());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn loaded_initiator_age_deadline_notifies_before_ready_traffic() {
        let mut alice = params("alice", INC_A);
        let mut bob = params("bob", INC_B);
        alice.keepalive_interval_ms = 60 * 1000;
        bob.keepalive_interval_ms = 60 * 1000;
        let ((sa, na, ra), (mut sb, mut nb, _rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;
        let ours = alice;
        let (driver, handle, mut events) = SessionDriver::new(sa, na, ra, ours);
        let task = tokio::spawn(driver.run());
        tokio::task::yield_now().await;
        for _ in 0..(24 * 60 - 1) {
            tokio::time::advance(Duration::from_secs(60)).await;
            send_test_frame(&mut sb, &mut nb, br#"{"type":"keepalive"}"#, &[])
                .await
                .unwrap();
            tokio::task::yield_now().await;
            assert!(events.try_recv().is_err());
        }
        // Both input and command arms remain ready when the deadline becomes due.
        for _ in 0..100 {
            send_test_frame(&mut sb, &mut nb, br#"{"type":"keepalive"}"#, &[])
                .await
                .unwrap();
            handle
                .send(OutboundFrame {
                    header_json: keepalive_header(None),
                    body: Vec::new(),
                })
                .await
                .unwrap();
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::RekeyDue { .. })
        ));
        assert!(!handle.is_closed());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn responder_age_does_not_trigger_rekey() {
        let mut alice = params("alice", INC_A);
        let mut bob = params("bob", INC_B);
        alice.keepalive_interval_ms = 60 * 1000;
        bob.keepalive_interval_ms = 60 * 1000;
        let ((mut sa, mut na, _ra), (sb, nb, rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice, bob.clone()).await;
        let ours = bob;
        let (driver, handle, mut events) = SessionDriver::new(sb, nb, rb, ours);
        let task = tokio::spawn(driver.run());
        tokio::task::yield_now().await;
        for _ in 0..(24 * 60 + 1) {
            tokio::time::advance(Duration::from_secs(60)).await;
            send_test_frame(&mut sa, &mut na, br#"{"type":"keepalive"}"#, &[])
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
        assert!(events.try_recv().is_err());
        assert!(!handle.is_closed());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn keepalives_maintain_the_session_and_are_consumed() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(carrier).await;
            // 1s keepalive cadence, 3s staleness window: run 4s idle — the
            // session must survive on keepalives alone and surface no events.
            let (da, _ha, mut ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            let (db, _hb, mut eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(da.run());
            tokio::spawn(db.run());

            tokio::select! {
                evt = ea.recv() => panic!("alice saw unexpected event: {evt:?}"),
                evt = eb.recv() => panic!("bob saw unexpected event: {evt:?}"),
                () = tokio::time::sleep(Duration::from_secs(4)) => {}
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_keepalive_without_a_watermark_stays_r3_byte_exact() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (mut sb, mut nb, _rb)) = establish_pair(carrier).await;
            let (driver, _handle, _events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            tokio::spawn(driver.run());

            let mut plaintext = Vec::new();
            tokio::time::timeout(
                Duration::from_secs(2),
                noise_recv(&mut sb, &mut nb, &mut plaintext),
            )
            .await
            .expect("keepalive should arrive")
            .unwrap();
            assert_eq!(
                plaintext,
                encode_frame(br#"{"type":"keepalive"}"#, &[]).unwrap()
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn set_watermark_attaches_it_to_the_next_keepalive() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (mut sb, mut nb, _rb)) = establish_pair(carrier).await;
            let (driver, handle, _events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            tokio::spawn(driver.run());

            let watermark = EffectRef {
                incarnation: INC_A.to_string(),
                seq: 41,
            };
            handle.set_watermark(watermark.clone()).await.unwrap();

            let mut plaintext = Vec::new();
            tokio::time::timeout(
                Duration::from_secs(2),
                noise_recv(&mut sb, &mut nb, &mut plaintext),
            )
            .await
            .expect("keepalive should arrive")
            .unwrap();
            let mut assembler = FrameAssembler::new(1024);
            let mut frames = assembler.feed(&plaintext).unwrap();
            assert_eq!(frames.len(), 1);
            assert_eq!(
                frames.remove(0).header,
                FedHeader::Keepalive {
                    confirmed_watermark: Some(watermark),
                    confirmed_effects: None,
                    echo: None,
                    echoed: None
                }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_lower_watermark_that_comes_later_changes_nothing() {
        let ((sa, na, ra), (sb, nb, rb)) = establish_pair(CarrierKind::Tcp).await;
        let (driver, handle, _events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
        let (peer, _peer_handle, mut peer_events) =
            SessionDriver::new(sb, nb, rb, params("bob", INC_B));
        tokio::spawn(driver.run());
        tokio::spawn(peer.run());
        let mark = |incarnation: &str, seq| EffectRef {
            incarnation: incarnation.into(),
            seq,
        };
        for (sent, expected) in [
            (mark(INC_A, 4), mark(INC_A, 4)),
            (mark(INC_A, 2), mark(INC_A, 4)),
            (mark(INC_A, 5), mark(INC_A, 5)),
            // Numbers of different incarnations can't be compared.
            (mark(INC_B, 1), mark(INC_B, 1)),
        ] {
            handle.set_watermark(sent).await.unwrap();
            let event = tokio::time::timeout(Duration::from_secs(2), peer_events.recv())
                .await
                .expect("watermark keepalive should arrive");
            assert!(
                matches!(&event, Some(SessionEvent::Keepalive { confirmed_watermark: Some(mark), .. }) if *mark == expected),
                "{event:?} instead of {expected:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_tracked_frame_is_reported_when_it_is_written_and_not_when_it_is_queued() {
        // The stream takes one record at a time, and nobody reads yet.
        let ((sa, na, ra), (mut sb, mut nb, _rb)) = establish_pair_with_capacity(
            CarrierKind::Tcp,
            params("alice", INC_A),
            params("bob", INC_B),
            1024,
        )
        .await;
        let (driver, handle, _events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
        let running = tokio::spawn(driver.run());
        let frame = |body: usize| OutboundFrame {
            header_json: effect_status_header(INC_A, 1),
            body: vec![7; body],
        };
        handle.send(frame(8 * 1024)).await.unwrap();
        let mut written = handle.send_tracked(frame(0)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(written.try_recv().is_err(), "the long frame is still ahead");
        let mut plaintext = Vec::new();
        while written.try_recv().is_err() {
            noise_recv(&mut sb, &mut nb, &mut plaintext).await.unwrap();
        }

        // If the session ends first, the receiver fails.
        handle.send(frame(8 * 1024)).await.unwrap();
        let unwritten = handle.send_tracked(frame(0)).await.unwrap();
        handle.fence();
        running.await.unwrap();
        assert!(unwritten.await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn prior_watermarks_are_sent_once_without_starving_current() {
        let ((sa, na, ra), (sb, nb, rb)) = establish_pair(CarrierKind::Tcp).await;
        let (driver, handle, _events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
        let (peer, _peer_handle, mut peer_events) =
            SessionDriver::new(sb, nb, rb, params("bob", INC_B));
        tokio::spawn(driver.run());
        tokio::spawn(peer.run());
        let current = EffectRef {
            incarnation: INC_A.into(),
            seq: 301,
        };
        let older = EffectRef {
            incarnation: INC_B.into(),
            seq: 100,
        };
        let oldest = EffectRef {
            incarnation: "0b9f3f5e-7c1a-4f4e-9d61-2f0c3a8e5b11".into(),
            seq: 20,
        };
        handle.set_watermark(current.clone()).await.unwrap();
        handle
            .set_prior_watermarks(vec![older.clone(), oldest.clone()])
            .await
            .unwrap();

        for expected in [
            current.clone(),
            older,
            current.clone(),
            oldest,
            current.clone(),
            current,
        ] {
            let event = tokio::time::timeout(Duration::from_secs(2), peer_events.recv())
                .await
                .expect("watermark keepalive should arrive");
            match event {
                Some(SessionEvent::Keepalive {
                    confirmed_watermark,
                    ..
                }) => {
                    assert_eq!(confirmed_watermark, Some(expected));
                }
                other => panic!("expected a keepalive, got {other:?}"),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_with_watermark_surfaces_as_an_event() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (da, _ha, mut ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            let (db, hb, _eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(da.run());
            tokio::spawn(db.run());

            let watermark = EffectRef {
                incarnation: INC_B.to_string(),
                seq: 42,
            };
            hb.set_watermark(watermark.clone()).await.unwrap();

            match tokio::time::timeout(Duration::from_secs(2), ea.recv())
                .await
                .expect("watermark event should arrive")
                .unwrap()
            {
                SessionEvent::Keepalive {
                    confirmed_watermark,
                    confirmed_effects,
                } => {
                    assert_eq!(confirmed_watermark, Some(watermark));
                    assert_eq!(confirmed_effects, None);
                }
                other => panic!("expected watermark event, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn confirmation_only_keepalive_surfaces_both_fields_together() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (da, _ha, mut ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            let (db, hb, _eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(da.run());
            tokio::spawn(db.run());
            let range = ConfirmedRange {
                incarnation: INC_A.to_string(),
                from: 0,
                to: 0,
            };
            hb.send(OutboundFrame {
                header_json: serde_json::to_vec(&serde_json::json!({
                    "type": "keepalive", "confirmed_effects": [{
                        "incarnation": range.incarnation, "from": range.from, "to": range.to
                    }]
                }))
                .unwrap(),
                body: Vec::new(),
            })
            .await
            .unwrap();
            match tokio::time::timeout(Duration::from_secs(30), ea.recv())
                .await
                .unwrap()
                .unwrap()
            {
                SessionEvent::Keepalive {
                    confirmed_watermark,
                    confirmed_effects,
                } => {
                    assert_eq!(confirmed_watermark, None);
                    assert_eq!(confirmed_effects, Some(vec![range]));
                }
                other => panic!("expected confirmation-only keepalive, got {other:?}"),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_outbound_frame_closes_stale_and_releases_session_owner() {
        let alice = params("alice", INC_A);
        let bob = params("bob", INC_B);
        let ((stream, noise, negotiated), held_peer) =
            establish_pair_with_capacity(CarrierKind::Tcp, alice.clone(), bob, 1_024).await;
        let (stream, write_blocked) = WritePendingStream::new(stream);
        let (driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, alice);
        let driver_task = tokio::spawn(driver.run());

        handle
            .send(OutboundFrame {
                header_json: call_header(INC_A, 51, "stub", None, None, None, 300_000),
                body: vec![b'x'; MAX_PLAINTEXT * 2],
            })
            .await
            .unwrap();
        write_blocked
            .await
            .expect("the test frame must exceed the unread duplex capacity");

        tokio::time::advance(Duration::from_secs(3)).await;
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("blocked outbound frame did not close at the staleness deadline")
            .expect("driver ended without reporting its close reason");
        assert!(
            matches!(event, SessionEvent::Closed(CloseReason::Stale)),
            "expected stale close for blocked outbound frame, got {event:?}"
        );
        driver_task.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .expect("session owner could not finish after the stale close")
                .is_none(),
            "a closed driver must release its event channel so the manager can continue"
        );
        assert!(
            handle
                .send(OutboundFrame {
                    header_json: keepalive_header(None),
                    body: Vec::new(),
                })
                .await
                .is_err(),
            "a stale session must stop accepting work before reconnect"
        );
        drop(held_peer);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_progressing_outbound_frame_completes_before_staleness_deadline() {
        let alice = params("alice", INC_A);
        let bob = params("bob", INC_B);
        let ((stream, noise, negotiated), (mut peer_stream, mut peer_noise, _)) =
            establish_pair_with_capacity(CarrierKind::Tcp, alice.clone(), bob, 1_024).await;
        let (driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, alice);
        let driver_task = tokio::spawn(driver.run());
        let header = call_header(INC_A, 52, "stub", None, None, None, 300_000);
        let body = vec![b'p'; MAX_PLAINTEXT * 3];
        let expected_records = planned_frame_chunks(&header, &body).len();
        let expected_body = body.clone();

        let reader = tokio::spawn(async move {
            let mut assembler = FrameAssembler::new(16 * 1024 * 1024);
            for _ in 0..expected_records {
                tokio::time::sleep(Duration::from_millis(400)).await;
                let mut plaintext = Vec::new();
                noise_recv(&mut peer_stream, &mut peer_noise, &mut plaintext)
                    .await
                    .expect("a progressing write must keep producing complete records");
                if let Some(frame) = assembler.feed(&plaintext).unwrap().into_iter().next() {
                    return frame;
                }
            }
            panic!("all planned records arrived without completing the outbound frame");
        });

        handle
            .send(OutboundFrame {
                header_json: header,
                body,
            })
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_millis(2_500), reader)
            .await
            .expect("slow progress was killed before the peer-silence deadline")
            .expect("slow reader task failed");
        assert_eq!(received.body, expected_body);
        driver_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fence_wins_when_blocked_write_and_staleness_deadline_are_ready() {
        let alice = params("alice", INC_A);
        let bob = params("bob", INC_B);
        let ((stream, noise, negotiated), held_peer) =
            establish_pair_with_capacity(CarrierKind::Tcp, alice.clone(), bob, 1_024).await;
        let (stream, write_blocked) = WritePendingStream::new(stream);
        let (driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, alice);
        let driver_task = tokio::spawn(driver.run());

        handle
            .send(OutboundFrame {
                header_json: call_header(INC_A, 53, "stub", None, None, None, 300_000),
                body: vec![b'f'; MAX_PLAINTEXT * 2],
            })
            .await
            .unwrap();
        write_blocked
            .await
            .expect("the test frame must block before fencing");
        handle.fence();
        tokio::time::advance(Duration::from_secs(3)).await;

        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("fencing did not preempt the blocked write")
            .expect("driver ended without reporting its close reason");
        assert!(
            matches!(
                event,
                SessionEvent::Closed(CloseReason::LocalClose { ref code })
                    if code == "fed_admission_fenced"
            ),
            "fence must beat a simultaneously ready stale deadline, got {event:?}"
        );
        driver_task.await.unwrap();
        drop(held_peer);

        // Make the admission fence and peer-staleness deadline ready while the
        // transport write is blocked; biased selection must choose the fence.
        let ((stream, noise, negotiated), direct_peer) = establish_pair(CarrierKind::Tcp).await;
        let (stream, _write_blocked) = WritePendingStream::blocked(stream);
        let (mut driver, direct_handle, _events) =
            SessionDriver::new(stream, noise, negotiated, params("alice", INC_A));
        driver.negotiated.peer_keepalive_interval_ms = 0;
        direct_handle.fence();
        let (reason, _) = driver.pump().await;
        assert!(
            matches!(reason, CloseReason::LocalClose { ref code } if code == "fed_admission_fenced"),
            "fence must remain first when its deadline tie is exact, got {reason:?}"
        );
        drop(direct_peer);
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_keepalive_write_closes_stale() {
        let ((stream, noise, negotiated), held_peer) = establish_pair(CarrierKind::Tcp).await;
        let (stream, write_blocked) = WritePendingStream::blocked(stream);
        let (driver, _handle, mut events) =
            SessionDriver::new(stream, noise, negotiated, params("alice", INC_A));
        let driver_task = tokio::spawn(driver.run());

        write_blocked
            .await
            .expect("the unread peer must block the first keepalive write");
        tokio::time::advance(Duration::from_secs(2)).await;
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("blocked keepalive did not close at the staleness deadline")
            .expect("driver ended without reporting its close reason");
        assert!(
            matches!(event, SessionEvent::Closed(CloseReason::Stale)),
            "expected stale close for blocked keepalive, got {event:?}"
        );
        driver_task.await.unwrap();
        drop(held_peer);
    }

    /// The outbound stall budget belongs to our own writes. A peer that keeps
    /// sending authenticated traffic but never reads stays live inbound, yet a
    /// frame we cannot write must still close the session once that write has
    /// made no progress for the window.
    #[tokio::test(start_paused = true)]
    async fn inbound_traffic_does_not_renew_a_stalled_write() {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        script.lock().unwrap().block_writes = true;
        let mut run = Box::pin(driver.run());
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        handle
            .send(OutboundFrame {
                header_json: keepalive_header(None),
                body: Vec::new(),
            })
            .await
            .unwrap();
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(1)).await;
            script_record(
                &script,
                &mut noise,
                &encode_frame(&keepalive_header(None), &[]).unwrap(),
            );
            assert!(
                futures_util::poll!(run.as_mut()).is_pending(),
                "the peer is live inbound and the write is still within its budget"
            );
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        script_record(
            &script,
            &mut noise,
            &encode_frame(&keepalive_header(None), &[]).unwrap(),
        );
        assert!(
            futures_util::poll!(run.as_mut()).is_ready(),
            "inbound keepalives must not extend a write that made no progress"
        );
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Closed(CloseReason::Stale))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_bye_write_closes_stale() {
        let ((stream, noise, negotiated), held_peer) = establish_pair(CarrierKind::Tcp).await;
        let (stream, write_blocked) = WritePendingStream::blocked(stream);
        let (driver, handle, mut events) =
            SessionDriver::new(stream, noise, negotiated, params("alice", INC_A));
        let driver_task = tokio::spawn(driver.run());

        handle.bye("fed_shutdown").await.unwrap();
        write_blocked
            .await
            .expect("the unread peer must block the BYE write");
        tokio::time::advance(Duration::from_secs(3)).await;
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("blocked BYE did not close at the staleness deadline")
            .expect("driver ended without reporting its close reason");
        assert!(
            matches!(event, SessionEvent::Closed(CloseReason::Stale)),
            "a BYE that cannot reach the wire by the deadline must close stale, got {event:?}"
        );
        driver_task.await.unwrap();
        drop(held_peer);
    }

    #[tokio::test]
    async fn last_seen_tracks_only_authenticated_nonempty_records() {
        use std::future::poll_fn;

        let ((sa, na, ra), (mut sb, mut nb, _rb)) = establish_pair(CarrierKind::Tcp).await;
        let (mut driver, _handle, _events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
        let timestamp = Arc::new(AtomicU64::new(0));
        driver.observe_last_seen(Arc::clone(&timestamp));
        let mut pump = Box::pin(driver.pump());
        async fn poll_pending<F: Future>(pump: &mut Pin<Box<F>>) {
            poll_fn(|cx| {
                assert!(pump.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        poll_pending(&mut pump).await;
        assert_eq!(
            timestamp.load(Ordering::Relaxed),
            0,
            "idle is not inbound traffic"
        );
        nb.send_chunk(&mut sb, &[]).await.unwrap();
        poll_pending(&mut pump).await;
        assert_eq!(
            timestamp.load(Ordering::Relaxed),
            0,
            "empty records are not liveness"
        );

        let keepalive = encode_frame(&keepalive_header(None), &[]).unwrap();
        nb.send_chunk(&mut sb, &keepalive[..4]).await.unwrap();
        poll_pending(&mut pump).await;
        let first = timestamp.load(Ordering::Relaxed);
        assert!(
            first > 0,
            "authenticated partial-frame progress must be observed"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
        nb.send_chunk(&mut sb, &keepalive[4..]).await.unwrap();
        poll_pending(&mut pump).await;
        let second = timestamp.load(Ordering::Relaxed);
        assert!(
            second > first,
            "a completed authenticated frame must advance last_seen"
        );
        nb.send_chunk(&mut sb, &[]).await.unwrap();
        poll_pending(&mut pump).await;
        assert_eq!(timestamp.load(Ordering::Relaxed), second);

        sb.write_all(&16u32.to_be_bytes()).await.unwrap();
        sb.write_all(&[0; 16]).await.unwrap();
        let _reason = pump.await;
        assert_eq!(
            timestamp.load(Ordering::Relaxed),
            second,
            "authentication failure is not liveness"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn empty_authenticated_records_do_not_postpone_staleness() {
        let ((sa, na, ra), (mut sb, mut nb, _rb)) = establish_pair(CarrierKind::Tcp).await;
        let (driver, _handle, mut events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
        let driver_task = tokio::spawn(driver.run());
        let empty_sender = tokio::spawn(async move {
            for _ in 0..4 {
                nb.send_chunk(&mut sb, &[]).await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        let event = tokio::time::timeout(Duration::from_millis(3_500), events.recv())
            .await
            .expect("empty authenticated records must not postpone the 3s staleness deadline")
            .expect("driver must report its close reason");
        assert!(
            matches!(event, SessionEvent::Closed(CloseReason::Stale)),
            "expected stale close, got {event:?}"
        );

        empty_sender.abort();
        driver_task.await.unwrap();
    }

    /// Run the same real TCP peer with or without withholding driver polls.
    /// The peer owns a separate runtime on an OS thread, so blocking this
    /// current-thread runtime cannot stop its authenticated keepalive writes.
    async fn loopback_keepalives_during_driver_stall() -> Option<CloseReason> {
        use std::future::{poll_fn, Future};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Poll;

        const INTERVAL: Duration = Duration::from_millis(500);
        // Four staleness windows (3 × INTERVAL each).
        const OBSERVATION: Duration = Duration::from_secs(6);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (connected, accepted) = tokio::join!(
            tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let mut peer = connected.unwrap();
        let mut local = accepted.unwrap().0;
        peer.set_nodelay(true).unwrap();
        local.set_nodelay(true).unwrap();
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let bob_public = bob.public();
        let pinned = [alice.public()];
        let (na, nb) = tokio::join!(
            initiate(&mut local, std::sync::Arc::new(alice.clone()), bob_public),
            respond(&mut peer, std::sync::Arc::new(bob.clone()), &pinned),
        );
        let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
        let mut pa = params("alice", INC_A);
        let pb = params("bob", INC_B);
        let (ra, rb) = tokio::join!(
            exchange_hello(&mut local, &mut na, &pa),
            exchange_hello(&mut peer, &mut nb, &pb),
        );
        rb.unwrap();
        // The hello refuses cadences under one second, but the driver's
        // staleness arithmetic is the same at any cadence. Shrinking the
        // negotiated cadence after the hello halves how long this real-clock
        // test runs while still observing four staleness windows.
        let mut ra = ra.unwrap();
        ra.peer_keepalive_interval_ms = INTERVAL.as_millis() as u64;
        pa.keepalive_interval_ms = ra.peer_keepalive_interval_ms;
        let local = local.into_std().unwrap();
        // peek on a duplicate observes kernel-buffered bytes without consuming
        // them or relying on Tokio's cached readiness from before the stall.
        let observer = local.try_clone().unwrap();
        let local = tokio::net::TcpStream::from_std(local).unwrap();
        let peer = peer.into_std().unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
        let sent = Arc::new(AtomicUsize::new(0));
        let peer_sent = Arc::clone(&sent);
        let peer_thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let mut peer = tokio::net::TcpStream::from_std(peer).unwrap();
                let keepalive = encode_frame(&keepalive_header(None), &[]).unwrap();
                let mut ticks = tokio::time::interval_at(Instant::now() + INTERVAL, INTERVAL);
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ready_tx.send(()).unwrap();
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut stop_rx => break,
                        _ = ticks.tick() => {
                            nb.send_all(&mut peer, &keepalive).await.unwrap();
                            peer_sent.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
        });
        ready_rx.await.unwrap();
        let (mut driver, _handle, _events) = SessionDriver::new(local, na, ra, pa);
        // Poll once before the stall to arm the actual driver's deadline and
        // record reader, rather than delaying construction of its stale window.
        let mut pump = Box::pin(driver.pump());
        poll_fn(|cx| {
            assert!(pump.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let started = Instant::now();
        std::thread::sleep(OBSERVATION);
        // Yield back to the executor after the deliberate stall while
        // keeping the driver unpolled; the socket probe below still precedes
        // the first post-stall poll of the driver.
        tokio::task::yield_now().await;
        let mut first_poll = true;
        let outcome = tokio::time::timeout(OBSERVATION, poll_fn(|cx| {
            if first_poll {
                let mut bytes = [0; 4096];
                let readable = observer.peek(&mut bytes).unwrap();
                let frames = sent.load(Ordering::SeqCst);
                eprintln!("first post-stall driver poll: buffered_bytes={readable}, peer_keepalive_frames={frames}, elapsed={:?}", started.elapsed());
                assert!(readable > 0, "keepalive bytes must already be in the socket");
                assert!(frames >= 3, "peer must keep writing across the stale window");
                first_poll = false;
            }
            pump.as_mut().poll(cx).map(|(reason, _)| reason)
        }))
        .await
        .ok();
        if let Some(reason) = &outcome {
            let mut bytes = [0; 4096];
            let unread = observer.peek(&mut bytes).unwrap();
            eprintln!("driver close: reason={reason:?}, unread_bytes={unread}");
            assert!(unread > 0, "driver must close with bytes still buffered");
        }
        let frames = sent.load(Ordering::SeqCst);
        stop_tx.send(()).unwrap();
        peer_thread.join().unwrap();
        assert!(
            frames >= 3,
            "peer must send across multiple staleness windows"
        );
        outcome
    }

    /// A live peer's authenticated keepalives are already kernel-buffered at
    /// the first driver poll after an executor stall. Overdue adjudication
    /// must read one of them before deciding, so the session stays open
    /// instead of being reaped Stale with live traffic unread.
    #[tokio::test(flavor = "current_thread")]
    async fn buffered_keepalives_should_survive_driver_stall() {
        let closed = loopback_keepalives_during_driver_stall().await;
        assert!(closed.is_none(), "live peer was reaped: {closed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn authenticated_keepalives_postpone_staleness() {
        let ((sa, na, ra), (mut sb, mut nb, _rb)) = establish_pair(CarrierKind::Tcp).await;
        let (driver, _handle, mut events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
        let driver_task = tokio::spawn(driver.run());
        let keepalive = encode_frame(&keepalive_header(None), &[]).unwrap();
        let keepalive_sender = tokio::spawn(async move {
            for _ in 0..4 {
                nb.send_chunk(&mut sb, &keepalive).await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        let event = tokio::time::timeout(Duration::from_millis(3_500), events.recv()).await;
        assert!(
            event.is_err(),
            "authenticated keepalives must postpone staleness, got {event:?}"
        );

        keepalive_sender.abort();
        driver_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn partial_frame_progress_postpones_staleness() {
        let ((sa, na, ra), (mut sb, mut nb, _rb)) = establish_pair(CarrierKind::Tcp).await;
        let (driver, _handle, mut events) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
        let driver_task = tokio::spawn(driver.run());
        let partial_frame = encode_frame(&keepalive_header(None), &[]).unwrap();
        let progress_sender = tokio::spawn(async move {
            for byte in partial_frame.into_iter().take(4) {
                nb.send_chunk(&mut sb, &[byte]).await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        let event = tokio::time::timeout(Duration::from_millis(3_500), events.recv()).await;
        assert!(
            event.is_err(),
            "authenticated partial-frame progress must postpone staleness, got {event:?}"
        );

        progress_sender.abort();
        driver_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn assembly_timeout_beats_sustained_ready_inbound() {
        let mut alice = params("alice", INC_A);
        alice.keepalive_interval_ms = 30_000;
        let mut bob = params("bob", INC_B);
        // The 90s staleness window must outlast the 60s assembly budget so this
        // test cannot pass by closing the session for staleness instead.
        bob.keepalive_interval_ms = 30_000;
        let ((sa, na, ra), (mut sb, mut nb, _rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;

        // Leave one frame incomplete, then keep authenticated records ready so
        // the assembly deadline must win without waiting for inbound to stop.
        nb.send_chunk(&mut sb, &[0]).await.unwrap();
        for _ in 0..4096 {
            nb.send_chunk(&mut sb, &[]).await.unwrap();
        }

        let (driver, handle, mut events) = SessionDriver::new(sa, na, ra, alice);
        let driver_task = tokio::spawn(driver.run());
        tokio::task::yield_now().await;
        tokio::time::advance(ASSEMBLY_TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            handle.is_closed(),
            "the assembly deadline must begin the close despite ready inbound"
        );

        // `Closed` follows the driver's bounded linger after its bye.
        match tokio::time::timeout(Duration::from_secs(30), events.recv()).await {
            Ok(Some(SessionEvent::Closed(CloseReason::Violation { what }))) => assert_eq!(
                what, "frame assembly exceeded its time budget",
                "unexpected violation label"
            ),
            other => panic!("expected assembly-timeout violation, got {other:?}"),
        }
        driver_task.await.unwrap();
    }

    /// Runs over in-memory pipes with paused time, so a session that waited for
    /// the peer's silence to run out instead would end after three seconds.
    #[tokio::test(start_paused = true)]
    async fn a_closed_pipe_ends_the_session_at_once() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (sb, _nb, _rb)) = establish_pair(carrier).await;
            let (da, _ha, mut ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            tokio::spawn(da.run());
            drop(sb);

            let start = Instant::now();
            let event = ea.recv().await.unwrap();
            assert!(
                matches!(
                    event,
                    SessionEvent::Closed(
                        CloseReason::Transport { .. } | CloseReason::TransportClosed { .. }
                    )
                ),
                "{carrier:?}: {event:?}"
            );
            assert!(start.elapsed() < Duration::from_secs(1), "{carrier:?}");
        }
    }

    // Paused time auto-advances to each timer, so the bounds are exact instead of
    // depending on how busy the machine is.
    #[tokio::test(start_paused = true)]
    async fn stale_close_fires_when_peer_holds_pipe_open_silently() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (da, _ha, mut ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            tokio::spawn(da.run());
            // Hold bob's endpoint open without running a driver: alice must reap
            // on staleness (3 × bob's advertised 1000ms) rather than hang.
            let _held = (sb, nb, rb);

            let start = Instant::now();
            match ea.recv().await.unwrap() {
                SessionEvent::Closed(CloseReason::Stale) => {}
                other => panic!("expected stale close, got {other:?}"),
            }
            let elapsed = start.elapsed();
            assert!(
                elapsed >= Duration::from_millis(2900) && elapsed < Duration::from_secs(6),
                "stale close at {elapsed:?}, expected ~3s"
            );
        }
    }

    #[tokio::test]
    async fn peer_bye_surfaces_with_code() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (da, _ha, mut ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            let (db, hb, _eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(da.run());
            tokio::spawn(db.run());

            hb.bye("fed_shutdown").await.unwrap();
            match ea.recv().await.unwrap() {
                SessionEvent::Closed(CloseReason::PeerBye { code }) => {
                    assert_eq!(code, "fed_shutdown");
                }
                other => panic!("expected peer bye, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn oversize_outbound_body_is_refused_not_sent() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((sa, na, mut ra), (sb, nb, rb)) = establish_pair(carrier).await;
            // Pretend the peer advertised a tiny cap: our engine must refuse to
            // transmit an over-cap body (the §6 sender-side rule).
            ra.peer_max_body_bytes = 4096;
            let (da, ha, _ea) = SessionDriver::new(sa, na, ra, params("alice", INC_A));
            let (db, _hb, mut eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(da.run());
            tokio::spawn(db.run());

            assert!(matches!(
                ha.send(OutboundFrame {
                    header_json: call_header(INC_A, 1, "stub", None, None, None, 300_000),
                    body: vec![0u8; 4097],
                })
                .await,
                Err(SessionSendError::BodyTooLarge { .. })
            ));
            // Then a small one that fits.
            ha.send(OutboundFrame {
                header_json: call_header(INC_A, 2, "stub", None, None, None, 300_000),
                body: b"tiny".to_vec(),
            })
            .await
            .unwrap();

            // Bob sees ONLY seq 2 — the oversize frame never hit the wire.
            match eb.recv().await.unwrap() {
                SessionEvent::Frame(frame) => match frame.header {
                    FedHeader::Call { effect, .. } => assert_eq!(effect.seq, 2),
                    other => panic!("expected call, got {other:?}"),
                },
                other => panic!("expected frame, got {other:?}"),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn violation_close_sends_bye_and_reports() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((mut sa, mut na, _ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (db, _hb, mut eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(db.run());

            // Alice bypasses the engine and sends a hello post-negotiation (§6
            // violation) — bob must bye + close with Violation.
            let hello_again = encode_frame(
                &encode_hello(&params("alice", INC_A), &HelloAnnouncement::default()),
                &[],
            )
            .unwrap();
            send_plaintext(&mut sa, &mut na, &hello_again)
                .await
                .unwrap();

            match eb.recv().await.unwrap() {
                SessionEvent::Closed(CloseReason::Violation { what }) => {
                    assert!(what.contains("hello"), "unexpected violation label: {what}");
                }
                other => panic!("expected violation close, got {other:?}"),
            }

            // And alice can read the bye off the wire.
            let mut plaintext = Vec::new();
            noise_recv(&mut sa, &mut na, &mut plaintext).await.unwrap();
            let mut asm = FrameAssembler::new(1024);
            let frames = asm.feed(&plaintext).unwrap();
            assert!(frames.iter().any(|f| matches!(
                &f.header,
                FedHeader::Bye { code, .. } if code == "fed_protocol_violation"
            )));
        }
    }

    include!("session_remote_pair_tests.rs");

    #[tokio::test(start_paused = true)]
    async fn pairing_result_after_hello_gets_protocol_violation_bye_and_close() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((mut sa, mut na, _ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (driver, _handle, mut events) =
                SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            let task = tokio::spawn(driver.run());
            let frame =
                encode_frame(br#"{"type":"pairing_result","outcome":"granted"}"#, &[]).unwrap();
            send_plaintext(&mut sa, &mut na, &frame).await.unwrap();
            let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
                .await
                .expect("pairing_result after hello must close as protocol violation")
                .unwrap();
            assert!(
                matches!(event, SessionEvent::Closed(CloseReason::Violation { .. })),
                "pairing_result after hello must close as protocol violation: {event:?}"
            );
            let mut plaintext = Vec::new();
            noise_recv(&mut sa, &mut na, &mut plaintext).await.unwrap();
            let frames = FrameAssembler::new(4096).feed(&plaintext).unwrap();
            assert!(
                matches!(&frames[0].header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")
            );
            task.await.unwrap();
            let mut byte = [0];
            let closed = tokio::io::AsyncReadExt::read(&mut sa, &mut byte).await;
            match closed {
                Ok(0) => {}
                // Over a WebSocket the bye is followed by the WebSocket close,
                // which the carrier reports as the end of the stream.
                Err(error)
                    if matches!(carrier, CarrierKind::Ws)
                        && error.kind() == std::io::ErrorKind::UnexpectedEof => {}
                other => panic!("violation bye must be followed by transport close: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn another_unknown_type_after_hello_is_still_ignored() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((mut sa, mut na, _ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (driver, _handle, mut events) =
                SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            let task = tokio::spawn(driver.run());
            let frame = encode_frame(
                br#"{"type":"future_additive_type","anything":true}"#,
                b"opaque",
            )
            .unwrap();
            send_plaintext(&mut sa, &mut na, &frame).await.unwrap();
            // A following bye is an ordered sentinel: the unknown frame must
            // neither reach composition nor close the session before that bye.
            let bye = encode_frame(&bye_header("fed_goodbye", ""), &[]).unwrap();
            send_plaintext(&mut sa, &mut na, &bye).await.unwrap();
            let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(event, SessionEvent::Closed(CloseReason::PeerBye { ref code }) if code == "fed_goodbye"),
                "unknown type must remain ignored: {event:?}"
            );
            task.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_confirmation_ranges_use_existing_violation_bye() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((mut sa, mut na, _ra), (sb, nb, rb)) = establish_pair(carrier).await;
            let (db, _hb, mut eb) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
            tokio::spawn(db.run());
            let malformed = encode_frame(
                &serde_json::to_vec(&serde_json::json!({
                    "type": "keepalive", "confirmed_effects": [{
                        "incarnation": INC_A, "from": 2, "to": 1
                    }]
                }))
                .unwrap(),
                &[],
            )
            .unwrap();
            send_plaintext(&mut sa, &mut na, &malformed).await.unwrap();
            assert!(matches!(
                eb.recv().await.unwrap(),
                SessionEvent::Closed(CloseReason::Violation { .. })
            ));
            let mut plaintext = Vec::new();
            noise_recv(&mut sa, &mut na, &mut plaintext).await.unwrap();
            let mut asm = FrameAssembler::new(1024);
            let frames = asm.feed(&plaintext).unwrap();
            assert!(frames.iter().any(|f| matches!(&f.header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")));
        }
    }

    #[test]
    fn call_frame_builder_emits_body_omitted_only_when_true() {
        let ordinary: serde_json::Value = serde_json::from_slice(&call_frame_header(
            INC_A, 42, "response", false, true, false,
        ))
        .unwrap();
        assert!(!ordinary.as_object().unwrap().contains_key("body_omitted"));

        let omitted: serde_json::Value =
            serde_json::from_slice(&call_frame_header(INC_A, 42, "response", false, true, true))
                .unwrap();
        assert_eq!(
            omitted.as_object().unwrap().get("body_omitted"),
            Some(&serde_json::Value::Bool(true))
        );
    }

    #[tokio::test]
    async fn outbound_headers_satisfy_inbound_schema() {
        // The interop self-check: every header constructor produces bytes our
        // own inbound parser accepts.
        let watermark = EffectRef {
            incarnation: INC_A.to_string(),
            seq: 7,
        };
        for header in [
            keepalive_header(None),
            keepalive_header(Some(&watermark)),
            catalog_header(7),
            call_header(INC_A, 42, "aft", None, None, None, 300_000),
            call_header(
                INC_A,
                43,
                "quota",
                Some(&CallSurface::Management),
                Some(true),
                Some(&watermark),
                1_000,
            ),
            call_frame_header(INC_A, 42, "response", false, true, false),
            call_frame_header(INC_A, 42, "response", false, true, true),
            call_frame_header(INC_A, 42, "stream_data", true, false, false),
            call_cancel_header(INC_A, 42),
            effect_status_header(INC_A, 42),
            effect_status_result_header(
                INC_A,
                42,
                EPOCH_A,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                false,
                true,
            ),
            effect_status_result_header(
                INC_A,
                43,
                EPOCH_A,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Error),
                true,
                true,
            ),
            effect_status_result_header(
                INC_A,
                44,
                EPOCH_A,
                EffectStatusKind::Busy,
                None,
                false,
                false,
            ),
        ] {
            parse_header(&header).unwrap();
        }
    }

    /// A peer that floods calls to an unconfigured module fills the driver's
    /// events channel; the composition layer's refusals fill the commands
    /// channel. With both 256-deep channels full, the driver used to park inside
    /// an inline `events.send(..).await` while the composition layer parked at
    /// `handle.send(..)` — a permanent wedge. The staged-event pump must keep
    /// draining commands and delivering every call.
    #[tokio::test]
    async fn refused_call_flood_does_not_deadlock_the_session() {
        let mut alice = params("alice", INC_A);
        let mut bob = params("bob", INC_B);
        // Long keepalive cadences on both sides: a long peer staleness window so
        // this test cannot pass by closing stale instead of proving the driver
        // stays responsive under backpressure, and a long local cadence so the
        // driver's own keepalive writes cannot block on the unread peer.
        alice.keepalive_interval_ms = 30_000;
        bob.keepalive_interval_ms = 30_000;
        let ((sa, na, ra), (mut sb, mut nb, _rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;
        let (driver, handle, events) = SessionDriver::new(sa, na, ra, alice);
        let driver_task = tokio::spawn(driver.run());

        // Enough calls to fill both the 256-deep events channel and the 256-deep
        // commands channel, plus margin so the wedge is reached.
        let count = (CHANNEL_DEPTH * 2 + 64) as u64;

        // Bob floods alice with calls to an unconfigured module. Each surfaces as
        // a SessionEvent::Frame. We do not drain events, so the events channel
        // fills and the driver must stage rather than block on delivery.
        for seq in 1..=count {
            let h = call_header(INC_B, seq, "unconfigured", None, None, None, 300_000);
            nb.send_all(&mut sb, &encode_frame(&h, b"{}").unwrap())
                .await
                .unwrap();
        }

        // The composition layer answers each refused call by enqueueing a command
        // and drains the delivered calls, alternating: drain one call, send one
        // refusal. It is the ONLY task draining events, so when the commands
        // channel fills (old code: the driver is parked at events.send and never
        // drains commands) it blocks at handle.send and stops draining events —
        // the other half of the wedge. The command type is incidental: any command
        // fills the commands channel, so set_watermark exercises the same deadlock
        // without needing the peer to read outbound frames.
        // Keep the session owner alive after the composition task finishes;
        // dropping its last handle explicitly requests shutdown.
        let _session_owner = handle.clone();
        let composition = tokio::spawn(async move {
            let mut events = events;
            let mut received = Vec::new();
            let mut sent = 0;
            while sent < count {
                handle
                    .set_watermark(EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: sent + 1,
                    })
                    .await
                    .unwrap();
                sent += 1;
                match events.recv().await {
                    Some(SessionEvent::Frame(frame)) => {
                        let FedHeader::Call { effect, .. } = frame.header else {
                            panic!("expected call, got {frame:?}");
                        };
                        received.push(effect.seq);
                    }
                    Some(SessionEvent::Closed(_)) | None => break,
                    other => panic!("expected call frame, got {other:?}"),
                }
            }
            (received, sent, events)
        });

        // A wedged session never lets the composition task finish: it blocks at
        // handle.send (commands full) and stops draining events, so neither side
        // can move.
        let (received, sent, mut events) = tokio::time::timeout(
            Duration::from_secs(30),
            composition,
        )
        .await
        .expect("refused-call flood deadlocked the session: the composition task never finished")
        .expect("composition task panicked");
        assert_eq!(
            sent, count,
            "every refusal command must be accepted by the driver"
        );
        assert_eq!(received, (1..=count).collect::<Vec<_>>());

        // The session must still be responsive: a fresh call is delivered.
        let fresh_seq = count + 1;
        let h = call_header(INC_B, fresh_seq, "unconfigured", None, None, None, 300_000);
        nb.send_all(&mut sb, &encode_frame(&h, b"{}").unwrap())
            .await
            .unwrap();
        let evt = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .expect("session was not responsive after the refused-call flood")
            .expect("session closed before the fresh call");
        match evt {
            SessionEvent::Frame(frame) => {
                let FedHeader::Call { effect, .. } = frame.header else {
                    panic!("expected call, got {frame:?}");
                };
                assert_eq!(effect.seq, fresh_seq);
            }
            other => panic!("expected call frame, got {other:?}"),
        }

        driver_task.abort();
    }

    /// The property that makes a backpressured session survivable: even while an
    /// event is pending (the events channel is full), the deadline still fires
    /// and closes the session as local overload, not unobserved peer silence.
    #[tokio::test(start_paused = true)]
    async fn staleness_fires_while_an_event_is_pending() {
        let mut alice = params("alice", INC_A);
        let mut bob = params("bob", INC_B);
        // Alice's own keepalive cadence is long so no keepalive write races the
        // staleness deadline (which would close the session via the write-side
        // check instead of the outer pump arm this test targets). Bob's short
        // cadence gives a 3s peer-staleness window.
        alice.keepalive_interval_ms = 30_000;
        bob.keepalive_interval_ms = 1_000;
        let ((sa, na, ra), (mut sb, mut nb, _rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;
        let (driver, _handle, mut events) = SessionDriver::new(sa, na, ra, alice);
        let driver_task = tokio::spawn(driver.run());

        // Fill the events channel so the driver stages an event and stops reading
        // inbound. The staleness deadline must still fire.
        let count = (CHANNEL_DEPTH + 1) as u64;
        for seq in 1..=count {
            let h = call_header(INC_B, seq, "unconfigured", None, None, None, 300_000);
            nb.send_all(&mut sb, &encode_frame(&h, b"{}").unwrap())
                .await
                .unwrap();
        }
        // Let the driver deliver the first CHANNEL_DEPTH events and stage the next.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // No more inbound: the peer goes silent. Advance past the 3s staleness
        // window (bob's 1s cadence × 3).
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;

        // The events channel is full of the buffered calls; the Closed event is
        // queued behind them and follows the driver's bounded linger, since an
        // overload leaves the peer's later bytes unread. Drain until the stale
        // close surfaces.
        let mut saw_call = 0;
        let event = loop {
            let evt = tokio::time::timeout(Duration::from_secs(30), events.recv())
                .await
                .expect("staleness did not fire while an event was pending")
                .expect("driver ended without reporting its close reason");
            match evt {
                SessionEvent::Frame(_) => saw_call += 1,
                other => break other,
            }
        };
        assert!(
            matches!(
                event,
                SessionEvent::Closed(CloseReason::LocalOverload {
                    queue: "session_events"
                })
            ),
            "expected local overload close while an event was pending, got {event:?}"
        );
        assert!(
            saw_call > 0,
            "expected the buffered calls to precede the stale close"
        );
        driver_task.await.unwrap();
    }

    /// The revocation path the wedge used to disable: fencing a session whose
    /// events channel is full (an event is pending) must still close it.
    #[tokio::test(start_paused = true)]
    async fn fence_closes_a_backpressured_session() {
        let alice = params("alice", INC_A);
        let bob = params("bob", INC_B);
        let ((sa, na, ra), (mut sb, mut nb, _rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;
        let (driver, handle, mut events) = SessionDriver::new(sa, na, ra, alice);
        let driver_task = tokio::spawn(driver.run());

        // Fill the events channel so the driver stages an event and stops reading
        // inbound. The admission fence must still close the session.
        let count = (CHANNEL_DEPTH + 1) as u64;
        for seq in 1..=count {
            let h = call_header(INC_B, seq, "unconfigured", None, None, None, 300_000);
            nb.send_all(&mut sb, &encode_frame(&h, b"{}").unwrap())
                .await
                .unwrap();
        }
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        handle.fence();

        // The events channel is full of the buffered calls; the Closed event is
        // queued behind them. Drain until the fenced close surfaces.
        let mut saw_call = 0;
        let event = loop {
            let evt = tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .expect("fence did not close the backpressured session")
                .expect("driver ended without reporting its close reason");
            match evt {
                SessionEvent::Frame(_) => saw_call += 1,
                other => break other,
            }
        };
        assert!(
            matches!(
                event,
                SessionEvent::Closed(CloseReason::LocalClose { ref code })
                    if code == "fed_admission_fenced"
            ),
            "fence must close a backpressured session, got {event:?}"
        );
        assert!(
            saw_call > 0,
            "expected the buffered calls to precede the fenced close"
        );
        driver_task.await.unwrap();
    }

    /// Under sustained inbound pressure the staged-event pump must preserve event
    /// order and drop nothing.
    #[tokio::test]
    async fn events_are_ordered_and_nothing_is_dropped_under_inbound_pressure() {
        let mut alice = params("alice", INC_A);
        let mut bob = params("bob", INC_B);
        // Long keepalive cadences on both sides: a long peer staleness window so
        // draining the flood cannot race the 3s staleness deadline, and a long
        // local cadence so the driver's own keepalive writes cannot block on the
        // unread peer.
        alice.keepalive_interval_ms = 30_000;
        bob.keepalive_interval_ms = 30_000;
        let ((sa, na, ra), (mut sb, mut nb, _rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;
        let (driver, _handle, mut events) = SessionDriver::new(sa, na, ra, alice);
        let driver_task = tokio::spawn(driver.run());

        let count = (CHANNEL_DEPTH * 3 + 17) as u64;
        for seq in 1..=count {
            let h = call_header(INC_B, seq, "unconfigured", None, None, None, 300_000);
            nb.send_all(&mut sb, &encode_frame(&h, b"{}").unwrap())
                .await
                .unwrap();
        }

        let mut received = Vec::new();
        for _ in 0..count {
            let evt = tokio::time::timeout(Duration::from_secs(30), events.recv())
                .await
                .expect("a call was dropped or the session stalled under inbound pressure")
                .expect("session closed before all calls were delivered");
            match evt {
                SessionEvent::Frame(frame) => {
                    let FedHeader::Call { effect, .. } = frame.header else {
                        panic!("expected call, got {frame:?}");
                    };
                    received.push(effect.seq);
                }
                other => panic!("expected call frame, got {other:?}"),
            }
        }
        assert_eq!(received, (1..=count).collect::<Vec<_>>());
        driver_task.abort();
    }

    // -----------------------------------------------------------------------
    // Hello identity fields (r6.5 machine_id, r6.6 key records): bounds,
    // emission and vectors
    // -----------------------------------------------------------------------

    use crate::frame::{
        parse_header, KeyRecord, KeyRecordError, KeyRecordSeen, VersionedKey, KEY_RECORD_MAX_KINDS,
        KEY_RECORD_MAX_KIND_BYTES, KEY_RECORD_MAX_VALUE_HEX,
    };

    /// The largest version the wire allows, 2^63-1, and one past it.
    const MAX_VERSION: &str = "9223372036854775807";
    const PAST_MAX_VERSION: &str = "9223372036854775808";

    /// Our side's production hello, as a JSON object, with `edit` applied.
    fn crafted_hello(
        edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) -> Vec<u8> {
        let mut doc: serde_json::Value = serde_json::from_slice(&encode_hello(
            &params("bob", INC_B),
            &HelloAnnouncement::default(),
        ))
        .unwrap();
        edit(doc.as_object_mut().unwrap());
        serde_json::to_vec(&doc).unwrap()
    }

    /// Run the real `exchange_hello` on one side against a peer that sends
    /// `header` as its hello, and return what the local side concluded.
    async fn receive_hello(header: Vec<u8>) -> Result<NegotiatedSession, HelloError> {
        receive_hello_record(encode_frame(&header, &[]).unwrap()).await
    }

    async fn receive_hello_record(record: Vec<u8>) -> Result<NegotiatedSession, HelloError> {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let pinned = [alice.public()];
        let (na, nb) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(alice.clone()), bob.public()),
            respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned),
        );
        let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
        send_plaintext(&mut b, &mut nb, &record).await.unwrap();
        exchange_hello(&mut a, &mut na, &params("alice", INC_A)).await
    }

    /// The first bytes of a frame sent in the same Noise message as the hello
    /// are kept for the session driver, which completes the frame from the
    /// peer's next message. Dropping them with the hello assembler would
    /// desynchronise the stream.
    #[tokio::test]
    async fn hello_does_not_accept_and_discard_partial_suffix() {
        let keepalive = watermark_keepalive(9);
        let mut record = bob_hello_frame();
        record.extend_from_slice(&keepalive[..3]);
        let (mut events, _handle, mut peer, mut peer_noise) = hello_then_driver(record).await;
        send_plaintext(&mut peer, &mut peer_noise, &keepalive[3..])
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .expect("the split frame completes in the driver");
        assert!(
            matches!(
                &event,
                Some(SessionEvent::Keepalive {
                    confirmed_watermark: Some(EffectRef { seq: 9, .. }),
                    ..
                })
            ),
            "hello must not accept and discard partial authenticated suffix: {event:?}"
        );
    }

    #[tokio::test]
    async fn first_non_hello_header_is_rejected_without_waiting_for_body() {
        let header = call_header(INC_B, 1, "stub", None, None, None, 300_000);
        let mut record = (header.len() as u32).to_le_bytes().to_vec();
        record.extend_from_slice(&header);
        record.extend_from_slice(&4096u32.to_le_bytes());
        let result =
            tokio::time::timeout(Duration::from_secs(30), receive_hello_record(record)).await;
        assert!(
            matches!(result, Ok(Err(HelloError::Protocol { .. }))),
            "known non-hello header must fail before receiving its body: {result:?}"
        );
    }

    #[tokio::test]
    async fn pairing_result_before_hello_gets_protocol_violation_bye_and_close() {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let pinned = [alice.public()];
        let (na, nb) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(alice.clone()), bob.public()),
            respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned)
        );
        let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
        let task = tokio::spawn(async move {
            let error = exchange_hello(&mut a, &mut na, &params("alice", INC_A))
                .await
                .expect_err("pairing_result before hello must be refused");
            assert!(matches!(error, HelloError::Protocol { .. }));
            assert!(send_hello_refusal_bye(&mut a, &mut na, &error)
                .await
                .unwrap());
            // The ordinary accept path drops this transport after the refusal.
        });
        let frame = encode_frame(br#"{"type":"pairing_result","outcome":"granted"}"#, &[]).unwrap();
        send_plaintext(&mut b, &mut nb, &frame).await.unwrap();
        // The dialing side sends its hello only as the answer to one, so the
        // bye is its first and only frame.
        let mut plaintext = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(30),
            noise_recv(&mut b, &mut nb, &mut plaintext),
        )
        .await
        .expect("pairing_result before hello must receive a violation bye")
        .unwrap();
        let frames = FrameAssembler::new(4096).feed(&plaintext).unwrap();
        assert!(
            matches!(&frames[0].header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")
        );
        task.await.unwrap();
        let mut byte = [0];
        assert_eq!(
            tokio::io::AsyncReadExt::read(&mut b, &mut byte)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn send_rejects_oversized_body_and_header_before_enqueue() {
        let mut bob = params("bob", INC_B);
        bob.max_body_bytes = 4096;
        let alice = params("alice", INC_A);
        let ((stream, noise, negotiated), (_peer, _noise, _)) =
            establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;
        let (mut driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, alice);
        for (index, frame) in [
            OutboundFrame {
                header_json: call_header(INC_A, 1, "stub", None, None, None, 300_000),
                body: vec![0; 4097],
            },
            OutboundFrame {
                header_json: vec![b' '; 65537],
                body: vec![],
            },
        ]
        .into_iter()
        .enumerate()
        {
            let expected = if index == 0 {
                SessionSendError::BodyTooLarge {
                    actual: 4097,
                    limit: 4096,
                }
            } else {
                SessionSendError::HeaderTooLarge {
                    actual: 65537,
                    limit: 65536,
                }
            };
            assert_eq!(
                handle.send(frame).await,
                Err(expected),
                "oversize frame admission must return its typed size error"
            );
            assert!(
                driver.commands.try_recv().is_err(),
                "oversize frame must not enter command queue"
            );
        }
        handle
            .send(OutboundFrame {
                header_json: keepalive_header(None),
                body: vec![],
            })
            .await
            .unwrap();
        assert!(matches!(
            driver.commands.try_recv(),
            Ok(SessionCommand::Send(_))
        ));
    }

    #[tokio::test]
    async fn malformed_attempt_id_gets_protocol_violation_bye() {
        for id in [
            serde_json::json!("short"),
            serde_json::json!("AB".repeat(16)),
            serde_json::json!(1),
        ] {
            let alice = DeviceKeypair::generate().unwrap();
            let bob = DeviceKeypair::generate().unwrap();
            let (mut a, mut b) = tokio::io::duplex(1 << 20);
            let pinned = [alice.public()];
            let (na, nb) = tokio::join!(
                initiate(&mut a, std::sync::Arc::new(alice.clone()), bob.public()),
                respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned)
            );
            let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
            let mut header: serde_json::Value = serde_json::from_slice(&encode_hello(
                &params("bob", INC_B),
                &HelloAnnouncement::default(),
            ))
            .unwrap();
            header["connection_attempt_id"] = id;
            send_plaintext(
                &mut b,
                &mut nb,
                &encode_frame(&serde_json::to_vec(&header).unwrap(), &[]).unwrap(),
            )
            .await
            .unwrap();
            let error = exchange_hello(&mut a, &mut na, &params("alice", INC_A))
                .await
                .expect_err("a malformed connection_attempt_id must be refused, not normalized");
            assert!(matches!(error, HelloError::Protocol { .. }));
            assert!(
                send_hello_refusal_bye(&mut a, &mut na, &error)
                    .await
                    .unwrap(),
                "authenticated schema failure must get a bye"
            );
            // This hello can't be read, so the bye takes the place of ours.
            let mut plaintext = Vec::new();
            noise_recv(&mut b, &mut nb, &mut plaintext).await.unwrap();
            let frames = FrameAssembler::new(4096).feed(&plaintext).unwrap();
            assert!(
                matches!(&frames[0].header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hello_refusal_bye_does_not_outlive_hello_deadline() {
        let ((stream, mut noise, _), (_peer, _noise, _)) = establish_pair(CarrierKind::Tcp).await;
        let (mut stream, _) = WritePendingStream::blocked(stream);
        let start = Instant::now();
        // The refusal carries the end of its hello exchange's budget.
        let error = HelloError::Protocol {
            what: "bad hello".into(),
            deadline: start + Duration::from_millis(500),
        };
        let mut send = Box::pin(send_hello_refusal_bye(&mut stream, &mut noise, &error));
        assert!(
            futures_util::poll!(send.as_mut()).is_pending(),
            "protocol bye must use bounded writer"
        );
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(matches!(send.await, Err(ByeSendError::Timeout)));
        assert_eq!(Instant::now() - start, Duration::from_millis(500));
    }

    fn hex_value(chars: usize) -> String {
        "ab".repeat(chars / 2) + if chars % 2 == 1 { "a" } else { "" }
    }

    #[tokio::test]
    async fn hello_lets_you_add_tolerates_unknown_words_and_wrong_types() {
        use serde_json::json;
        for (wire, expected) in [
            (
                json!(["phone", "future", "app", "app", "computer"]),
                Some(vec!["app", "computer", "phone"]),
            ),
            (json!(["future"]), Some(vec![])),
            (json!([]), Some(vec![])),
            (json!("phone"), None),
            (json!(["phone", true]), None),
            (json!(null), None),
        ] {
            let announcement = accepted("lets_you_add", wire).await;
            assert_eq!(
                announcement.lets_you_add.map(|classes| classes.classes()),
                expected
            );
        }
    }

    #[tokio::test]
    async fn hello_hub_strict_fields_receive_limits_unsupported() {
        let hub = serde_json::json!({"choice": {"kind": "computer",
            "fingerprint": "11".repeat(16), "generation": "3", "set_by": "22".repeat(16)},
            "pin": {"spki_sha256": "ab".repeat(32), "leaf_port": 7422}});
        let received = accepted("hub", hub.clone()).await;
        assert!(!received.hub_detached);
        assert_eq!(received.hub.unwrap().to_wire(), hub);
        let nested = serde_json::json!({"hub_detached": true, "choice": hub["choice"]});
        assert_refused("hub", nested.clone()).await;
        for value in [hub.clone(), nested, serde_json::json!("bad hub")] {
            let received = receive_hello(crafted_hello(|doc| {
                doc.insert("hub_detached".into(), true.into());
                doc.insert("hub".into(), value);
            }))
            .await
            .expect("a detached hello does not interpret its hub")
            .peer_announcement;
            assert!(received.hub_detached);
            assert!(received.hub.is_none());
        }
        for value in [
            serde_json::json!(false),
            serde_json::json!(1),
            serde_json::json!("true"),
            serde_json::json!(null),
            serde_json::json!({"value": true}),
            serde_json::json!([true]),
        ] {
            let received = receive_hello(crafted_hello(|doc| {
                doc.insert("hub_detached".into(), value);
                doc.insert("hub".into(), hub.clone());
            }))
            .await
            .expect("only a boolean true is a detachment")
            .peer_announcement;
            assert!(!received.hub_detached);
            assert_eq!(received.hub.unwrap().to_wire(), hub);
        }
        for generation in [
            serde_json::json!("00"),
            serde_json::json!(3),
            serde_json::json!("9223372036854775808"),
            serde_json::json!("-1"),
        ] {
            let mut bad = hub.clone();
            bad["choice"]["generation"] = generation;
            assert_refused("hub", bad).await;
        }
        for (field, value) in [
            ("fingerprint", serde_json::json!("AB".repeat(16))),
            ("set_by", serde_json::json!("bad")),
            ("kind", serde_json::json!("peer")),
            ("extra", serde_json::json!(true)),
        ] {
            let mut bad = hub.clone();
            bad["choice"][field] = value;
            assert_refused("hub", bad).await;
        }
        for value in [
            serde_json::json!(null),
            serde_json::json!({}),
            serde_json::json!({"choice": {}}),
        ] {
            assert_refused("hub", value).await;
        }
        for port in [
            serde_json::json!(0),
            serde_json::json!(65536),
            serde_json::json!("7422"),
        ] {
            let mut bad = hub.clone();
            bad["pin"]["leaf_port"] = port;
            assert_refused("hub", bad).await;
        }
        for kind in ["none", "hosted"] {
            let value = serde_json::json!({"choice": {"kind": kind, "generation": "0", "set_by": "11".repeat(16)}});
            assert_eq!(
                accepted("hub", value.clone()).await.hub.unwrap().to_wire(),
                value
            );
        }
    }

    /// One r6.6 entry: `{"pub": ..., "version": ...}`.
    fn entry(public: &str, version: &str) -> serde_json::Value {
        serde_json::json!({"pub": public, "version": version})
    }

    fn record_of(keys: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "keys": keys })
    }

    fn record_with_kinds(kinds: usize) -> serde_json::Value {
        let keys: serde_json::Map<String, serde_json::Value> = (0..kinds)
            .map(|i| (format!("kind_{i}"), entry("00", "1")))
            .collect();
        record_of(serde_json::Value::Object(keys))
    }

    fn record_with_pub(public: &str) -> serde_json::Value {
        record_of(serde_json::json!({ "seal_x25519": entry(public, "1") }))
    }

    fn record_with_kind(kind: &str) -> serde_json::Value {
        record_of(serde_json::json!({ kind: entry("00", "1") }))
    }

    fn record_with_version(version: serde_json::Value) -> serde_json::Value {
        record_of(serde_json::json!({ "msgsig_ed25519": {"pub": "00", "version": version} }))
    }

    fn seen_with_kinds(kinds: usize) -> serde_json::Value {
        let map: serde_json::Map<String, serde_json::Value> = (0..kinds)
            .map(|i| (format!("kind_{i}"), serde_json::json!("1")))
            .collect();
        serde_json::Value::Object(map)
    }

    async fn accepted(field: &str, value: serde_json::Value) -> HelloAnnouncement {
        let field = field.to_string();
        receive_hello(crafted_hello(|doc| {
            doc.insert(field, value);
        }))
        .await
        .unwrap_or_else(|error| panic!("hello refused: {error}"))
        .peer_announcement
    }

    async fn assert_refused(field: &str, value: serde_json::Value) {
        let shown = value.to_string();
        let field_name = field.to_string();
        let error = receive_hello(crafted_hello(|doc| {
            doc.insert(field_name, value);
        }))
        .await
        .expect_err(&format!("hello with {field} = {shown} must be refused"));
        assert_eq!(
            error.bye_code(),
            Some("fed_limits_unsupported"),
            "{field} = {shown} was refused as {error}, not as a limits violation"
        );
    }

    #[test]
    fn the_side_with_the_lower_newest_version_is_the_older_one() {
        use OlderSide::{Them, Us};
        for (ours, theirs, older) in [
            (&[1][..], &[2, 3][..], Some(Us)),
            (&[2, 3], &[1], Some(Them)),
            (&[1, 4], &[2, 3], Some(Them)),
            (&[1, 2], &[2, 3], None),
            (&[1], &[], None),
        ] {
            assert_eq!(
                OlderSide::between(ours, theirs),
                older,
                "{ours:?} {theirs:?}"
            );
        }
    }

    /// fed-wire §6 lists a non-empty `versions` among the hello's valid
    /// ranges, so an empty list is a limits refusal. It must not be answered
    /// as a version mismatch, which is for a non-empty list with no common
    /// entry.
    #[tokio::test]
    async fn hello_with_empty_versions_is_a_limits_refusal() {
        assert_refused("versions", serde_json::json!([])).await;
    }

    /// Both hello maps accept up to eight kinds; the ninth is a limits refusal.
    #[tokio::test]
    async fn hello_key_record_kind_count_is_bounded_at_eight() {
        for kinds in [3, 4, 5, 8] {
            let announced = accepted("key_record", record_with_kinds(kinds)).await;
            assert_eq!(announced.key_record.unwrap().keys().len(), kinds);
            let announced = accepted("key_record_seen", seen_with_kinds(kinds)).await;
            assert_eq!(announced.key_record_seen.unwrap().versions().len(), kinds);
        }
        assert_refused("key_record", record_with_kinds(9)).await;
        assert_refused("key_record_seen", seen_with_kinds(9)).await;
        assert_eq!(KEY_RECORD_MAX_KINDS, 8);
    }

    /// Both maps carry at least one kind: one passes, an empty map is refused,
    /// because a sender with nothing to say omits the field instead.
    #[tokio::test]
    async fn hello_key_record_maps_must_carry_at_least_one_kind() {
        let announced = accepted("key_record", record_with_kinds(1)).await;
        assert_eq!(announced.key_record.unwrap().keys().len(), 1);
        let announced = accepted("key_record_seen", seen_with_kinds(1)).await;
        assert_eq!(announced.key_record_seen.unwrap().versions().len(), 1);
        assert_refused("key_record", record_with_kinds(0)).await;
        assert_refused("key_record_seen", seen_with_kinds(0)).await;
    }

    /// fed-wire r6.6: a kind is 1 to 32 bytes of `[a-z0-9_]`, in both maps.
    #[tokio::test]
    async fn hello_key_record_kind_names_are_bounded() {
        assert_eq!(KEY_RECORD_MAX_KIND_BYTES, 32);
        for len in [1, 32] {
            let kind = "k".repeat(len);
            let announced = accepted("key_record", record_with_kind(&kind)).await;
            assert!(announced.key_record.unwrap().get(&kind).is_some());
            let announced = accepted("key_record_seen", serde_json::json!({ &kind: "1" })).await;
            assert_eq!(announced.key_record_seen.unwrap().get(&kind), Some(1));
        }
        for kind in [
            String::new(),
            "k".repeat(33),
            "Seal".into(),
            "seal-x".into(),
        ] {
            assert_refused("key_record", record_with_kind(&kind)).await;
            assert_refused("key_record_seen", serde_json::json!({ &kind: "1" })).await;
        }
    }

    /// fed-wire r6.6: each `pub` is 1 to 256 hex characters, of even length
    /// and lowercase. 2 and 256 pass; empty, 255 and 257 (odd), and 258 (even
    /// but over, so the length bound is seen on its own) are refused.
    #[tokio::test]
    async fn hello_key_record_pub_is_bounded_at_1_to_256_even_hex() {
        assert_eq!(KEY_RECORD_MAX_VALUE_HEX, 256);
        for chars in [2, 256] {
            let announced = accepted("key_record", record_with_pub(&hex_value(chars))).await;
            let record = announced.key_record.unwrap();
            assert_eq!(record.get("seal_x25519").unwrap().public.len(), chars);
        }
        for chars in [0, 1, 255, 257, 258] {
            assert_refused("key_record", record_with_pub(&hex_value(chars))).await;
        }
        assert_refused("key_record", record_with_pub("ABCD")).await;
        assert_refused("key_record", record_with_pub("zz")).await;
    }

    /// A version is a canonical decimal string at most 2^63-1, in both maps:
    /// `0`, `10` and 2^63-1 pass; leading zeros, 2^63, a JSON number, a sign,
    /// a fraction and the empty string are refused.
    #[tokio::test]
    async fn hello_key_versions_are_canonical_decimals_within_i64() {
        for (text, value) in [("0", 0), ("10", 10), (MAX_VERSION, i64::MAX as u64)] {
            let announced =
                accepted("key_record", record_with_version(serde_json::json!(text))).await;
            let record = announced.key_record.unwrap();
            assert_eq!(record.get("msgsig_ed25519").unwrap().version, value);
            let seen = accepted(
                "key_record_seen",
                serde_json::json!({"msgsig_ed25519": text}),
            )
            .await;
            assert_eq!(
                seen.key_record_seen.unwrap().get("msgsig_ed25519"),
                Some(value)
            );
        }
        for bad in [
            serde_json::json!("00"),
            serde_json::json!("007"),
            serde_json::json!(PAST_MAX_VERSION),
            serde_json::json!("99999999999999999999"),
            serde_json::json!(7),
            serde_json::json!("-1"),
            serde_json::json!("+1"),
            serde_json::json!("1.0"),
            serde_json::json!(""),
            serde_json::json!(null),
        ] {
            assert_refused("key_record", record_with_version(bad.clone())).await;
            assert_refused(
                "key_record_seen",
                serde_json::json!({"msgsig_ed25519": bad}),
            )
            .await;
        }
    }

    /// An entry is exactly `{pub, version}`: both fields pass, and an entry
    /// with an extra field, with either field missing, with a non-string
    /// `pub`, or that is not an object at all is refused.
    #[tokio::test]
    async fn hello_key_record_entry_has_exactly_pub_and_version() {
        let announced = accepted(
            "key_record",
            record_of(serde_json::json!({"seal_x25519": entry("0a", "3")})),
        )
        .await;
        assert_eq!(
            announced.key_record.unwrap().get("seal_x25519"),
            Some(&VersionedKey::new("0a", 3))
        );
        for bad in [
            serde_json::json!({"pub": "0a", "version": "3", "alg": "x"}),
            serde_json::json!({"pub": "0a"}),
            serde_json::json!({"version": "3"}),
            serde_json::json!({"pub": 10, "version": "3"}),
            serde_json::json!({}),
            serde_json::json!(["0a", "3"]),
        ] {
            assert_refused(
                "key_record",
                record_of(serde_json::json!({"seal_x25519": bad})),
            )
            .await;
        }
        // The record itself is exactly `{keys}`: no keys, keys that are not
        // an object, an extra field, or not an object at all are refused.
        assert_refused("key_record", serde_json::json!({})).await;
        assert_refused("key_record", serde_json::json!({"keys": ["seal_x25519"]})).await;
        assert_refused(
            "key_record",
            serde_json::json!({"keys": {"seal_x25519": entry("0a", "3")}, "note": "x"}),
        )
        .await;
        assert_refused("key_record", serde_json::json!("not an object")).await;
        assert_refused("key_record_seen", serde_json::json!(["msgsig_ed25519"])).await;
    }

    /// r6.6 replaces the r6.5 shapes with no transition: a record-wide
    /// `generation`, bare string values under `keys`, and a scalar
    /// `key_record_seen` are all refused, including a `generation` sent beside
    /// otherwise valid r6.6 entries.
    #[tokio::test]
    async fn hello_refuses_the_r6_5_key_record_shapes() {
        assert_refused(
            "key_record",
            serde_json::json!({"generation": "3", "keys": {"seal_x25519": "00"}}),
        )
        .await;
        assert_refused(
            "key_record",
            serde_json::json!({"generation": "3", "keys": {"seal_x25519": entry("00", "3")}}),
        )
        .await;
        assert_refused(
            "key_record",
            record_of(serde_json::json!({"seal_x25519": "00"})),
        )
        .await;
        assert_refused("key_record_seen", serde_json::json!("2")).await;
    }

    /// A kind named twice is refused whole. On the wire a repeated kind is a
    /// duplicate JSON key, which the strict header parser refuses before any
    /// bound is checked (fed-wire §5), so the hello fails as a protocol
    /// violation; the builder refuses it by name.
    #[tokio::test]
    async fn a_repeated_kind_is_refused() {
        let doubled = |key: &str| {
            let one = serde_json::to_string(&entry("00", "1")).unwrap();
            let header = String::from_utf8(crafted_hello(|doc| {
                doc.insert(key.to_string(), serde_json::json!({}));
            }))
            .unwrap();
            let (field, pair) = if key == "key_record" {
                (
                    format!("\"{key}\":{{}}"),
                    format!("\"{key}\":{{\"keys\":{{\"k\":{one},\"k\":{one}}}}}"),
                )
            } else {
                (
                    format!("\"{key}\":{{}}"),
                    format!("\"{key}\":{{\"k\":\"1\",\"k\":\"1\"}}"),
                )
            };
            assert!(header.contains(&field));
            header.replace(&field, &pair).into_bytes()
        };
        for key in ["key_record", "key_record_seen"] {
            let error = receive_hello(doubled(key))
                .await
                .expect_err("a repeated kind must be refused");
            assert!(
                matches!(error, HelloError::Protocol { .. }),
                "{key}: {error:?}"
            );
        }
        assert_eq!(
            KeyRecord::new([
                ("k".to_string(), VersionedKey::new("00", 1)),
                ("k".to_string(), VersionedKey::new("00", 2)),
            ]),
            Err(KeyRecordError::DuplicateKind("k".to_string()))
        );
        assert_eq!(
            KeyRecordSeen::new([("k".to_string(), 1), ("k".to_string(), 2)]),
            Err(KeyRecordError::DuplicateKind("k".to_string()))
        );
    }

    /// The builder refuses what the parser refuses: a version over 2^63-1.
    #[test]
    fn the_builder_refuses_a_version_over_i64() {
        let at = |version| KeyRecord::new([("k".to_string(), VersionedKey::new("00", version))]);
        assert!(at(i64::MAX as u64).is_ok());
        assert!(at(i64::MAX as u64 + 1).is_err());
        assert!(KeyRecordSeen::new([("k".to_string(), i64::MAX as u64 + 1)]).is_err());
    }

    /// fed-wire r6.5: `machine_id` is exactly 32 lowercase hex characters.
    #[tokio::test]
    async fn hello_machine_id_must_be_32_lowercase_hex() {
        let id = "fedcba9876543210fedcba9876543210";
        let announced = accepted("machine_id", serde_json::json!(id)).await;
        assert_eq!(announced.machine_id.as_deref(), Some(id));
        for bad in [
            serde_json::json!(&id[..31]),
            serde_json::json!(format!("{id}0")),
            serde_json::json!(id.to_ascii_uppercase()),
            serde_json::json!("gedcba9876543210fedcba9876543210"),
            serde_json::json!(""),
            serde_json::json!(12),
        ] {
            assert_refused("machine_id", bad).await;
        }
    }

    /// A hello with none of the three fields negotiates exactly as before, and
    /// they are absent from the negotiated view.
    #[tokio::test]
    async fn hello_without_identity_fields_announces_nothing() {
        let negotiated = receive_hello(crafted_hello(|_| {})).await.unwrap();
        assert_eq!(negotiated.peer_announcement, HelloAnnouncement::default());
    }

    /// The emitter omits a field that is `None`: an empty value would be a
    /// protocol violation on every receiver.
    #[test]
    fn encode_hello_omits_absent_identity_fields() {
        let doc: serde_json::Value = serde_json::from_slice(&encode_hello(
            &params("bob", INC_B),
            &HelloAnnouncement::default(),
        ))
        .unwrap();
        for field in ["machine_id", "key_record", "key_record_seen"] {
            assert!(doc.get(field).is_none(), "{field} emitted while absent");
        }
    }

    const HELLO_IDENTITY_VECTORS: &str =
        "../../test-vectors/hello-identity-v3/hello-identity.jsonl";

    /// The fixed hello parameters every vector is built on.
    fn vector_params() -> HelloParams {
        HelloParams {
            max_subscriptions: crate::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16_777_216,
            max_in_flight: 64,
            keepalive_interval_ms: 15_000,
            incarnation: INC_A.to_string(),
            ledger_epoch: "9b1d5c2e-0f3a-4e7b-8c6d-1a2b3c4d5e6f".to_string(),
            device_name: "vector-host".to_string(),
            features: vec![FEATURE_MGMT_V1.to_string(), FEATURE_EFFECTS_V1.to_string()],
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }

    /// Two kinds at different versions: each key is versioned on its own.
    fn vector_record() -> KeyRecord {
        KeyRecord::new([
            (
                "seal_x25519".to_string(),
                VersionedKey::new("11".repeat(32), 2),
            ),
            (
                "msgsig_ed25519".to_string(),
                VersionedKey::new("22".repeat(32), 3),
            ),
        ])
        .unwrap()
    }

    fn vector_seen() -> KeyRecordSeen {
        KeyRecordSeen::new([
            ("msgsig_ed25519".to_string(), 5),
            ("seal_x25519".to_string(), 1),
        ])
        .unwrap()
    }

    /// Accepted vectors: a name and the announcement the production builder
    /// turns into the header.
    fn accepted_vector_inputs() -> Vec<(&'static str, &'static str, HelloAnnouncement)> {
        vec![
            (
                "hello_without_identity_fields",
                "a peer that predates r6.5, or a phone: all three absent",
                HelloAnnouncement::default(),
            ),
            (
                "hello_machine_id_only",
                "a machine with an id and no key record to announce",
                HelloAnnouncement {
                    machine_id: Some("fedcba9876543210fedcba9876543210".to_string()),
                    ..HelloAnnouncement::default()
                },
            ),
            (
                "hello_all_identity_fields",
                "id, a record whose kinds carry their own versions as decimal strings, and the \
                 version held of each of the receiver's kinds",
                HelloAnnouncement {
                    machine_id: Some("fedcba9876543210fedcba9876543210".to_string()),
                    key_record: Some(vector_record()),
                    key_record_seen: Some(vector_seen()),
                    hub: None,
                    hub_detached: false,
                    lets_you_add: None,
                },
            ),
            (
                "hello_key_maps_five_kinds",
                "both maps accept a fifth kind after the reader limit was raised",
                HelloAnnouncement {
                    key_record: Some(KeyRecord::from_wire(&record_with_kinds(5)).unwrap()),
                    key_record_seen: Some(KeyRecordSeen::from_wire(&seen_with_kinds(5)).unwrap()),
                    ..HelloAnnouncement::default()
                },
            ),
            (
                "hello_key_maps_eight_kinds",
                "both maps accept the inclusive eight-kind reader limit",
                HelloAnnouncement {
                    key_record: Some(KeyRecord::from_wire(&record_with_kinds(8)).unwrap()),
                    key_record_seen: Some(KeyRecordSeen::from_wire(&seen_with_kinds(8)).unwrap()),
                    ..HelloAnnouncement::default()
                },
            ),
        ]
    }

    /// Refused vectors: the all-fields production hello with one field
    /// replaced by a value outside exactly one bound.
    fn refused_vector_inputs() -> Vec<(&'static str, &'static str, &'static str, serde_json::Value)>
    {
        let msgsig =
            |value: serde_json::Value| record_of(serde_json::json!({"msgsig_ed25519": value}));
        vec![
            (
                "refuse_machine_id_uppercase",
                "machine_id must be lowercase hex",
                "machine_id",
                serde_json::json!("FEDCBA9876543210FEDCBA9876543210"),
            ),
            (
                "refuse_key_record_nine_kinds",
                "at most 8 kinds",
                "key_record",
                record_with_kinds(9),
            ),
            (
                "refuse_key_record_empty_keys",
                "a record carries at least one kind; a sender with no keys omits key_record",
                "key_record",
                record_with_kinds(0),
            ),
            (
                "refuse_key_record_empty_kind",
                "a kind is 1 to 32 bytes of [a-z0-9_]",
                "key_record",
                record_with_kind(""),
            ),
            (
                "refuse_key_record_kind_33_bytes",
                "a kind is at most 32 bytes",
                "key_record",
                record_with_kind(&"k".repeat(33)),
            ),
            (
                "refuse_key_record_kind_uppercase",
                "a kind is [a-z0-9_] only",
                "key_record",
                record_with_kind("Seal"),
            ),
            (
                "refuse_key_record_empty_pub",
                "a pub is 1 to 256 hex characters",
                "key_record",
                record_with_pub(""),
            ),
            (
                "refuse_key_record_pub_odd_length",
                "a pub is of even length",
                "key_record",
                record_with_pub(&hex_value(255)),
            ),
            (
                "refuse_key_record_pub_258_hex",
                "a pub is at most 256 hex characters",
                "key_record",
                record_with_pub(&hex_value(258)),
            ),
            (
                "refuse_key_record_pub_uppercase",
                "a pub is lowercase hex",
                "key_record",
                record_with_pub("ABCD"),
            ),
            (
                "refuse_key_record_version_leading_zero",
                "a version has one spelling: \"0\" is valid, \"03\" is not",
                "key_record",
                msgsig(entry("00", "03")),
            ),
            (
                "refuse_key_record_version_over_2_63_minus_1",
                "a version is at most 2^63-1",
                "key_record",
                msgsig(entry("00", PAST_MAX_VERSION)),
            ),
            (
                "refuse_key_record_version_numeric",
                "a version is a decimal string, never a JSON number",
                "key_record",
                msgsig(serde_json::json!({"pub": "00", "version": 3})),
            ),
            (
                "refuse_key_record_entry_extra_field",
                "an entry is exactly {pub, version}",
                "key_record",
                msgsig(serde_json::json!({"pub": "00", "version": "3", "alg": "ed25519"})),
            ),
            (
                "refuse_key_record_entry_missing_version",
                "an entry is exactly {pub, version}",
                "key_record",
                msgsig(serde_json::json!({"pub": "00"})),
            ),
            (
                "refuse_key_record_r6_5_shape",
                "r6.6 replaces r6.5: a record-wide generation with bare string values is refused",
                "key_record",
                serde_json::json!({"generation": "3", "keys": {"msgsig_ed25519": "00"}}),
            ),
            (
                "refuse_key_record_generation_beside_r6_6_entries",
                "a record-wide generation is refused even beside valid r6.6 entries",
                "key_record",
                serde_json::json!({"generation": "3", "keys": {"msgsig_ed25519": entry("00", "3")}}),
            ),
            (
                "refuse_key_record_seen_nine_kinds",
                "key_record_seen has at most 8 kinds",
                "key_record_seen",
                seen_with_kinds(9),
            ),
            (
                "refuse_key_record_seen_empty",
                "key_record_seen carries at least one kind; a sender holding nothing omits it",
                "key_record_seen",
                seen_with_kinds(0),
            ),
            (
                "refuse_key_record_seen_bad_kind",
                "a key_record_seen kind is 1 to 32 bytes of [a-z0-9_]",
                "key_record_seen",
                serde_json::json!({"Seal": "1"}),
            ),
            (
                "refuse_key_record_seen_leading_zero",
                "a key_record_seen version has one spelling: \"0\" is valid, \"02\" is not",
                "key_record_seen",
                serde_json::json!({"msgsig_ed25519": "02"}),
            ),
            (
                "refuse_key_record_seen_numeric",
                "a key_record_seen version is a decimal string, never a JSON number",
                "key_record_seen",
                serde_json::json!({"msgsig_ed25519": 2}),
            ),
            (
                "refuse_key_record_seen_over_2_63_minus_1",
                "a key_record_seen version is at most 2^63-1",
                "key_record_seen",
                serde_json::json!({"msgsig_ed25519": PAST_MAX_VERSION}),
            ),
            (
                "refuse_key_record_seen_r6_5_shape",
                "r6.6 replaces r6.5: a single decimal string is refused",
                "key_record_seen",
                serde_json::json!("2"),
            ),
        ]
    }

    fn generated_vector_rows() -> Vec<serde_json::Value> {
        let mut rows = Vec::new();
        for (name, note, announce) in accepted_vector_inputs() {
            let header: serde_json::Value =
                serde_json::from_slice(&encode_hello(&vector_params(), &announce)).unwrap();
            rows.push(serde_json::json!({"name": name, "note": note, "header": header}));
        }
        let (_, _, all) = accepted_vector_inputs()
            .into_iter()
            .find(|(name, _, _)| *name == "hello_all_identity_fields")
            .unwrap();
        for (name, note, field, value) in refused_vector_inputs() {
            let mut header: serde_json::Value =
                serde_json::from_slice(&encode_hello(&vector_params(), &all)).unwrap();
            header[field] = value;
            rows.push(serde_json::json!({
                "name": name,
                "note": note,
                "header": header,
                "refusal": "fed_limits_unsupported",
            }));
        }
        rows
    }

    fn committed_hello_identity_vectors() -> Vec<serde_json::Value> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(HELLO_IDENTITY_VECTORS);
        let raw = std::fs::read_to_string(&path).expect("hello identity vectors are readable");
        raw.lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with("//"))
            .map(|line| serde_json::from_str(line).expect("vector line is JSON"))
            .collect()
    }

    /// The committed vectors equal what the production builder emits today,
    /// accepted rows read back through the real hello exchange, and refused
    /// rows fail it with `fed_limits_unsupported`.
    #[tokio::test]
    async fn hello_identity_vectors_match_the_production_builder() {
        if std::env::var_os("UPDATE_HELLO_IDENTITY_VECTORS").is_some() {
            let path =
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(HELLO_IDENTITY_VECTORS);
            let mut output = String::new();
            for row in generated_vector_rows() {
                output.push_str(&serde_json::to_string(&row).unwrap());
                output.push('\n');
            }
            std::fs::write(path, output).unwrap();
        }
        let committed = committed_hello_identity_vectors();
        assert_eq!(
            committed.len(),
            29,
            "a truncated vector file must fail loudly"
        );
        assert_eq!(committed, generated_vector_rows());
        let accepted_inputs = accepted_vector_inputs();
        let mut consumed = 0;
        for row in &committed {
            let header = serde_json::to_vec(&row["header"]).unwrap();
            assert!(matches!(parse_header(&header), Ok(FedHeader::Hello(_))));
            let result = receive_hello(header).await;
            match row.get("refusal") {
                Some(code) => assert_eq!(
                    result.expect_err("refusal vector accepted").bye_code(),
                    code.as_str(),
                    "{}",
                    row["name"]
                ),
                None => {
                    let (_, _, expected) = accepted_inputs
                        .iter()
                        .find(|(name, _, _)| *name == row["name"])
                        .unwrap();
                    assert_eq!(&result.unwrap().peer_announcement, expected);
                }
            }
            consumed += 1;
        }
        assert_eq!(consumed, committed.len(), "every row is consumed");
    }

    #[test]
    fn deferred_marker_decode_preserves_every_json_type_and_absence() {
        let header = call_header(INC_A, 1, "stub", None, None, None, 30_000);
        assert!(matches!(
            parse_header(&header).unwrap(),
            FedHeader::Call { deferred: None, .. }
        ));
        for value in [
            serde_json::json!(true),
            serde_json::json!(false),
            serde_json::json!(null),
            serde_json::json!(42),
            serde_json::json!(1.5),
            serde_json::json!("later"),
            serde_json::json!([]),
            serde_json::json!({"future": [true]}),
        ] {
            let mut marked: serde_json::Value = serde_json::from_slice(&header).unwrap();
            marked["deferred"] = value.clone();
            let bytes = serde_json::to_vec(&marked).unwrap();
            assert!(
                matches!(parse_header(&bytes).unwrap(), FedHeader::Call { deferred: Some(decoded), .. } if decoded == value)
            );
        }
    }

    #[tokio::test]
    async fn hello_preserves_peer_offers_before_negotiation_filters() {
        let mut offered: Vec<String> = [
            FEATURE_MGMT_V1,
            FEATURE_EFFECTS_V1,
            FEATURE_EFFECTS_V2,
            FEATURE_SUBSCRIBE_V1,
            FEATURE_FRAMED_CALLS_V1,
            FEATURE_ON_BEHALF_V1,
            "deferred-v1",
            "future-\u{200b}feature\n",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        offered.extend((offered.len()..64).map(|i| format!("unknown-{i}")));
        let references: Vec<_> = offered.iter().map(String::as_str).collect();
        let ((_, _, local), (_, _, remote)) = establish_pair_with_params(
            CarrierKind::Tcp,
            params_with_features("alice", INC_A, &[FEATURE_MGMT_V1, FEATURE_EFFECTS_V1]),
            params_with_features("bob", INC_B, &references),
        )
        .await;
        assert_eq!(local.peer_offered_features, offered);
        assert_eq!(
            remote.peer_offered_features,
            [FEATURE_MGMT_V1, FEATURE_EFFECTS_V1]
        );
        assert!(!local.peer_supports_effects_v2());
        assert!(!local.peer_supports_subscriptions());
        assert!(!local.peer_supports_framed_calls());
        assert!(!local.peer_supports_on_behalf());
        assert!(!local.peer_features.iter().any(|f| f == "deferred-v1"));
        assert!(local
            .peer_features
            .iter()
            .any(|f| f == "future-\u{200b}feature\n"));
    }

    #[tokio::test]
    async fn claims_negotiation_requires_mgmt_and_on_behalf_in_both_hellos() {
        let sets = [
            vec![],
            vec![FEATURE_ON_BEHALF_V1],
            vec![FEATURE_MGMT_V1],
            vec![FEATURE_MGMT_V1, FEATURE_ON_BEHALF_V1],
        ];
        for ours in &sets {
            for theirs in &sets {
                let ((_, _, a), (_, _, b)) = establish_pair_with_params(
                    CarrierKind::Tcp,
                    params_with_features("alice", INC_A, ours),
                    params_with_features("bob", INC_B, theirs),
                )
                .await;
                let expected = ours.len() == 2 && theirs.len() == 2;
                assert_eq!(a.peer_supports_on_behalf(), expected, "{ours:?}/{theirs:?}");
                assert_eq!(b.peer_supports_on_behalf(), expected);
            }
        }
    }

    #[test]
    fn claims_frame_decode_defers_object_contents_to_admission() {
        let header = call_header(INC_A, 1, "stub", None, Some(true), None, 30_000);
        let claim = serde_json::json!({"kind":"future","unexpected":[1,{"nested":true}]});
        let bytes = call_header_with_claim(&header, Some(&claim));
        assert!(
            matches!(crate::frame::parse_header(&bytes).unwrap(),FedHeader::Call {on_behalf_of:Some(value),..} if value==claim)
        );
        for invalid in [
            serde_json::json!(null),
            serde_json::json!("sage"),
            serde_json::json!([]),
        ] {
            let bytes = call_header_with_claim(&header, Some(&invalid));
            assert_eq!(
                crate::frame::parse_header(&bytes),
                Err(crate::frame::HeaderError::FieldType {
                    field: "on_behalf_of"
                })
            );
        }
    }

    #[tokio::test]
    async fn call_origin_negotiates_only_with_all_features_in_both_hellos() {
        let all = [
            FEATURE_MGMT_V1,
            FEATURE_ON_BEHALF_V1,
            FEATURE_CALL_ORIGIN_V1,
        ];
        for missing in [None, Some(0), Some(1), Some(2)] {
            let subset: Vec<_> = all
                .iter()
                .copied()
                .enumerate()
                .filter_map(|(index, feature)| (missing != Some(index)).then_some(feature))
                .collect();
            for (ours, theirs) in [(&all[..], &subset[..]), (&subset[..], &all[..])] {
                let ((_, _, a), (_, _, b)) = establish_pair_with_params(
                    CarrierKind::Tcp,
                    params_with_features("alice", INC_A, ours),
                    params_with_features("bob", INC_B, theirs),
                )
                .await;
                assert_eq!(
                    a.peer_supports_call_origin(),
                    missing.is_none(),
                    "{ours:?}/{theirs:?}"
                );
                assert_eq!(b.peer_supports_call_origin(), missing.is_none());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn claims_unnegotiated_header_closes_before_a_call_is_delivered() {
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let ((mut sender, mut noise, _), (stream, session, negotiated)) =
                establish_pair(carrier).await;
            let (driver, _handle, mut events) =
                SessionDriver::new(stream, session, negotiated, params("bob", INC_B));
            let task = tokio::spawn(driver.run());
            let header = call_header_with_claim(
                &call_header(INC_A, 1, "stub", None, None, None, 30_000),
                Some(&serde_json::json!({"kind":"agent","agent_id":"sage"})),
            );
            send_plaintext(
                &mut sender,
                &mut noise,
                &encode_frame(&header, b"{}").unwrap(),
            )
            .await
            .unwrap();
            let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(event, SessionEvent::Closed(CloseReason::Violation { .. })),
                "unnegotiated claim reached application: {event:?}"
            );
            task.await.unwrap();
        }
    }

    /// A take by the consumer that lands after the pump counted the queue's
    /// bytes but before it starts waiting for the next take still wakes it:
    /// the event that did not fit is delivered at once, not left until the
    /// stale timer closes the session as an overload.
    #[tokio::test(start_paused = true)]
    async fn a_take_after_the_byte_count_still_wakes_delivery() {
        const BODY: usize = 1536 * 1024;
        let (mut driver, _handle, events, _peer, mut noise, script) = scripted_driver().await;
        // A 4 MiB event byte budget: two 1.5 MiB bodies fit, a third does not.
        driver.ours.max_body_bytes = 2 * 1024 * 1024;
        let events = Arc::new(std::sync::Mutex::new(events));
        let taken = Arc::new(AtomicBool::new(false));
        {
            let events = Arc::clone(&events);
            let taken = Arc::clone(&taken);
            driver.before_consumer_wait = Some(Box::new(move |queued, waiting| {
                if waiting && queued == 2 * BODY && !taken.swap(true, Ordering::AcqRel) {
                    assert!(events.lock().unwrap().try_recv().is_ok());
                }
            }));
        }
        for seq in 1..=3u64 {
            let header = call_frame_header(
                INC_B,
                seq,
                CallFrameKind::Response.as_str(),
                false,
                true,
                false,
            );
            let frame = encode_frame(&header, &vec![b'x'; BODY]).unwrap();
            for chunk in frame.chunks(MAX_PLAINTEXT) {
                script_record(&script, &mut noise, chunk);
            }
        }
        let mut run = Box::pin(driver.run());
        for _ in 0..256 {
            assert!(futures_util::poll!(run.as_mut()).is_pending());
        }
        assert!(
            taken.load(Ordering::Acquire),
            "the consumer's take never ran"
        );
        assert_eq!(
            events.lock().unwrap().len(),
            2,
            "the third body must be delivered once the consumer has taken the first"
        );
    }

    /// A consumer that closes its event queue without draining it leaves the
    /// queue's bytes counted forever. The pump must stop waiting for room the
    /// moment it learns the queue is closed; otherwise the failed wait, ready
    /// on every poll, starves the write of the shutdown bye.
    #[tokio::test]
    async fn a_closed_but_undrained_event_queue_does_not_starve_the_bye() {
        const BODY: usize = 1024 * 1024;
        let mut ours = params("bob", INC_B);
        // A 4 MiB event byte budget: four 1 MiB bodies fill it.
        ours.max_body_bytes = BODY as u64;
        ours.keepalive_interval_ms = 60_000;
        let ((mut wire, mut noise, _), (stream, driver_noise, negotiated)) =
            establish_pair_with_capacity(
                CarrierKind::Tcp,
                params("alice", INC_A),
                ours.clone(),
                8 << 20,
            )
            .await;
        let (driver, _handle, mut events) =
            SessionDriver::new(stream, driver_noise, negotiated, ours);
        let task = tokio::spawn(driver.run());
        let mut inbound = Vec::new();
        for seq in 1..=5u64 {
            let header = call_frame_header(
                INC_A,
                seq,
                CallFrameKind::Response.as_str(),
                false,
                true,
                false,
            );
            let frame = encode_frame(&header, &vec![b'x'; BODY]).unwrap();
            for chunk in frame.chunks(MAX_PLAINTEXT) {
                let mut record = Vec::new();
                noise.encrypt_outer_record_into(chunk, &mut record).unwrap();
                inbound.extend_from_slice(&record);
            }
        }
        wire.write_all(&inbound).await.unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while events.len() < 4 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the byte budget's worth of frames never arrived");
        events.close();
        let (frames, _end) = frames_until_end(&mut wire, &mut noise).await;
        assert!(
            matches!(
                frames.as_slice(),
                [FedFrame { header: FedHeader::Bye { code, .. }, .. }] if code == "fed_shutdown"
            ),
            "the peer must receive the shutdown bye; it read {} frames",
            frames.len()
        );
        let _ = tokio::time::timeout(Duration::from_secs(30), task).await;
    }

    /// The event queue is bounded by the bytes it holds, not only by its
    /// count: a consumer that stops reading pins at most
    /// `max(2 x max_body_bytes, 4 MiB)` of bodies, and taking one frame lets
    /// the next one through.
    #[tokio::test]
    async fn a_stalled_consumer_holds_at_most_the_event_byte_budget() {
        const BODY: usize = 64 * 1024;
        const BUDGET: usize = 4 * 1024 * 1024;
        let mut ours = params("bob", INC_B);
        ours.max_body_bytes = 1024 * 1024;
        ours.keepalive_interval_ms = 60_000;
        let mut theirs = params("alice", INC_A);
        theirs.keepalive_interval_ms = 60_000;
        let ((mut wire, mut noise, _), (stream, driver_noise, negotiated)) =
            establish_pair_with_capacity(CarrierKind::Tcp, theirs, ours.clone(), 8 << 20).await;
        let (driver, _handle, mut events) =
            SessionDriver::new(stream, driver_noise, negotiated, ours);
        let task = tokio::spawn(driver.run());
        let writer = tokio::spawn(async move {
            for seq in 1..=300u64 {
                let header = call_frame_header(
                    INC_A,
                    seq,
                    CallFrameKind::Response.as_str(),
                    false,
                    true,
                    false,
                );
                let frame = encode_frame(&header, &vec![b'x'; BODY]).unwrap();
                if noise.send_all(&mut wire, &frame).await.is_err() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        });
        let fits = BUDGET / BODY;
        tokio::time::timeout(Duration::from_secs(30), async {
            while events.len() < fits {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the budget's worth of frames never arrived");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let queued = events.len();
        assert!(
            queued * BODY <= BUDGET,
            "a stalled consumer's queue holds {queued} events with {} body bytes, over the {BUDGET}-byte budget",
            queued * BODY
        );
        assert!(matches!(events.recv().await, Some(SessionEvent::Frame(_))));
        tokio::time::timeout(Duration::from_secs(30), async {
            while events.len() < fits {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the driver did not resume once the consumer took a frame");
        writer.abort();
        task.abort();
    }

    /// A summary of an event that does not print a large body.
    fn event_summary(event: &Option<SessionEvent>) -> String {
        match event {
            Some(SessionEvent::Frame(frame)) => {
                format!("frame with a {}-byte body", frame.body.len())
            }
            other => format!("{other:?}"),
        }
    }

    /// A large frame that keeps arriving at 256 KiB/s gets a budget that
    /// grows with its declared length: a 16 MiB frame that needs 64 s
    /// completes instead of being closed at 60 s.
    #[tokio::test(start_paused = true)]
    async fn a_large_frame_progressing_at_256_kib_per_second_completes() {
        let mut ours = params("bob", INC_B);
        ours.keepalive_interval_ms = 60_000;
        let mut theirs = params("alice", INC_A);
        theirs.keepalive_interval_ms = 60_000;
        let ((mut wire, mut noise, _), (stream, driver_noise, negotiated)) =
            establish_pair_with_params(CarrierKind::Tcp, theirs, ours.clone()).await;
        let (driver, _handle, mut events) =
            SessionDriver::new(stream, driver_noise, negotiated, ours);
        let task = tokio::spawn(driver.run());
        let body = vec![b'z'; 16 * 1024 * 1024];
        let header = call_frame_header(
            INC_A,
            1,
            CallFrameKind::Response.as_str(),
            false,
            true,
            false,
        );
        let frame = encode_frame(&header, &body).unwrap();
        for chunk in frame.chunks(MAX_PLAINTEXT) {
            if noise.send_all(&mut wire, chunk).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(
                chunk.len() as u64 * 1000 / (256 * 1024),
            ))
            .await;
        }
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap();
        assert!(
            matches!(&event, Some(SessionEvent::Frame(frame)) if frame.body.len() == body.len()),
            "expected the whole frame, got {}",
            event_summary(&event)
        );
        drop(wire);
        task.abort();
    }

    /// The grown budget is still finite: a 4 MiB frame gets
    /// `4 MiB / 32 KiB/s = 128 s`, so one dripped at 16 KiB/s is closed as a
    /// violation near 128 s, not at 60 s and not when it would complete.
    #[tokio::test(start_paused = true)]
    async fn the_assembly_budget_still_ends_a_frame_slower_than_32_kib_per_second() {
        let mut ours = params("bob", INC_B);
        ours.keepalive_interval_ms = 60_000;
        let mut theirs = params("alice", INC_A);
        theirs.keepalive_interval_ms = 60_000;
        let ((mut wire, mut noise, _), (stream, driver_noise, negotiated)) =
            establish_pair_with_params(CarrierKind::Tcp, theirs, ours.clone()).await;
        let (driver, _handle, mut events) =
            SessionDriver::new(stream, driver_noise, negotiated, ours);
        let task = tokio::spawn(driver.run());
        let header = call_frame_header(
            INC_A,
            1,
            CallFrameKind::Response.as_str(),
            false,
            true,
            false,
        );
        let frame = encode_frame(&header, &vec![b'z'; 4 * 1024 * 1024]).unwrap();
        let started = Instant::now();
        let mut closed = None;
        for chunk in frame.chunks(MAX_PLAINTEXT) {
            if noise.send_all(&mut wire, chunk).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(
                chunk.len() as u64 * 1000 / (16 * 1024),
            ))
            .await;
            if let Ok(event) = events.try_recv() {
                closed = Some((Some(event), started.elapsed()));
                break;
            }
        }
        let (event, elapsed) = match closed {
            Some(seen) => seen,
            None => {
                let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
                    .await
                    .unwrap();
                (event, started.elapsed())
            }
        };
        assert!(
            matches!(&event, Some(SessionEvent::Closed(CloseReason::Violation { what })) if what.contains("assembly")),
            "expected an assembly-budget violation, got {}",
            event_summary(&event)
        );
        assert!(
            elapsed >= Duration::from_secs(120) && elapsed <= Duration::from_secs(140),
            "the 4 MiB frame was closed after {elapsed:?}, not near its 128 s budget"
        );
        drop(wire);
        task.abort();
    }

    /// Counts the reads that returned bytes.
    struct CountingReads<S> {
        inner: S,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for CountingReads<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let result = Pin::new(&mut self.inner).poll_read(cx, buf);
            if result.is_ready() && buf.filled().len() > before {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            result
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for CountingReads<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Small records waiting back to back on the carrier are read many per
    /// carrier read, not two reads (length prefix, then payload) per record.
    #[tokio::test]
    async fn back_to_back_small_records_share_carrier_reads() {
        const RECORDS: usize = 2000;
        let ((mut wire, mut noise, _), (stream, driver_noise, negotiated)) =
            establish_pair_with_capacity(
                CarrierKind::Tcp,
                params("alice", INC_A),
                params("bob", INC_B),
                8 << 20,
            )
            .await;
        // Every record is queued before the driver first reads.
        let keepalive = encode_frame(&keepalive_header(None), &[]).unwrap();
        for _ in 0..RECORDS {
            noise.send_all(&mut wire, &keepalive).await.unwrap();
        }
        let header = call_frame_header(
            INC_A,
            1,
            CallFrameKind::Response.as_str(),
            false,
            true,
            false,
        );
        noise
            .send_all(&mut wire, &encode_frame(&header, b"done").unwrap())
            .await
            .unwrap();
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (driver, _handle, mut events) = SessionDriver::new(
            CountingReads {
                inner: stream,
                reads: Arc::clone(&reads),
            },
            driver_noise,
            negotiated,
            params("bob", INC_B),
        );
        let task = tokio::spawn(driver.run());
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap();
        assert!(
            matches!(&event, Some(SessionEvent::Frame(frame)) if frame.body == b"done"),
            "{}",
            event_summary(&event)
        );
        let reads = reads.load(Ordering::Relaxed);
        assert!(
            reads * 8 <= RECORDS,
            "{reads} carrier reads for {} small records",
            RECORDS + 1
        );
        drop(wire);
        task.abort();
    }
}
