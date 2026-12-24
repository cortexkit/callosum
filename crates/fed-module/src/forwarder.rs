//! Serving-side call forwarder (fed-wire §8): the exposure boundary.
//!
//! Owns everything between an inbound `call` fed-frame and the single
//! terminal `call_frame` it produces: surface-specific strict body parse +
//! re-serialize (§8.1/§8.3), per-call exposure enforcement against the
//! profile policy plus the live authority snapshot, duplicate-effect refusal
//! (§8.2), `max_in_flight` admission (§8.7),
//! deadline/cancel with the terminal-winner rule (§8.4), audit rows, and the
//! two-layer error taxonomy (§8.5).
//!
//! Local dispatch is behind [`LocalDispatch`] so every rule here is provable
//! against a scripted fake; the production impl wraps `SubcConsumer` and adds
//! no semantics.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering},
        Arc, Mutex as StdMutex,
    },
    time::Duration,
};

#[cfg(test)]
use std::collections::{HashSet, VecDeque};
#[cfg(test)]
use std::time::Instant;

use fed_core::time::now_ms as now_unix_ms;
use fed_core::{
    catalog::{WireExecutionMode, WireOpKind},
    frame::{CallSurface, EffectRef},
    profile::{valid_operation_name, ExposeEntry, Peer},
};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;
use subc_control::RouteTargetPin;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::{
    effect_status_hold::{RunningDispatch, RunningDispatches},
    runtime::{
        declared_operations as phone_switches, CatalogWatchValue, DispatchAuthoritySnapshot,
        InboundDispatchGuard, PeerAdmission,
    },
    store::{AuditEvent, FedStore},
    subc::{PeerDispatchStage, PeerDispatchTimings},
};

#[cfg(any(test, feature = "fault-hooks"))]
use crate::store::FaultPoint;

mod audit_queue;
mod canonical;
mod effect_registry;
mod restart_wait;

pub(crate) use audit_queue::AuditJob;
pub use canonical::{canonicalize_call_body, CanonicalCall};
pub(crate) use canonical::{canonicalize_framed_management_body, canonicalize_management_body};
#[cfg(test)]
use canonical::{number_round_trips, ExactDecimal};
#[cfg(test)]
use effect_registry::SETTLED_RING;
pub use effect_registry::{EffectRegistry, RingAdmission};
use effect_registry::{
    LedgeredHold, OtherCopy, Promotion, PureReservationGuard, ReserveError, SessionOwner,
};
use restart_wait::{RestartWait, ResumedRead};

const FED_DISPATCH_AMBIGUOUS: &str = "fed_dispatch_ambiguous";
const FED_MUTABILITY_STALE: &str = "fed_mutability_stale";
/// A framed call (fed-wire §8.1) to an operation that declares no payload
/// limit, or to a surface other than management. Refused before admission.
pub(crate) const FED_PAYLOAD_NOT_ACCEPTED: &str = "fed_payload_not_accepted";
/// A framed call whose payload exceeds its operation's declared `max_bytes`.
/// Refused before admission.
pub(crate) const FED_PAYLOAD_TOO_LARGE: &str = "fed_payload_too_large";
pub(crate) const INTERNAL_WIRE_MESSAGE: &str = "internal error";
/// A management call to a module whose sharing switches are not known yet
/// (fed-wire §8.3). Refused before admission and before the final dispatch
/// fence lets anything run, so it always proves non-execution.
pub(crate) const FED_NOT_READY: &str = "fed_not_ready";
const MODULE_NOT_READY_MESSAGE: &str = "this module is not available yet";
/// One sentence true for any device class held out of the vault by a remote
/// pairing, telling the person what allows it without naming an app.
const VAULT_HOLD_MESSAGE: &str =
    "this device was added through another computer and may not use the vault here until a person at this computer allows it";
const FED_LINK_NOT_QUANTUM_SAFE: &str = "fed_link_not_quantum_safe";
const LINK_NOT_QUANTUM_SAFE_MESSAGE: &str =
    "this connection isn't quantum-safe, so the secrets for alerts can't be sent over it";
/// The refusal for a target module that is not running. It proves the call
/// never reached the module, so the caller may retry it.
const FED_TARGET_UNAVAILABLE: &str = "fed_target_unavailable";
const TARGET_UNAVAILABLE_MESSAGE: &str = "target module is unavailable";

/// Local management operation that returns every peer the one accessor for
/// peer names and sealing keys serves.
pub const PEER_KEYS_READ_OPERATION: &str = "callosum.peer_keys_read";

/// Locally-served operations that are never callable through federation.
/// `identity_read` returns public values, but has no legitimate remote caller;
/// `account_read` reveals which account this machine is enrolled in;
/// `push_device_read` can expose account-scoped state; `peer_keys_read` would
/// let a remote peer ask for another machine's sealing keys; `fed.effect_status`
/// reports this machine's origin-side effect state. The peer expose list is not
/// trusted for any of them, so accidental entries cannot widen access.
pub(crate) const NEVER_FEDERATE_MANAGEMENT_OPERATIONS: &[&str] = &[
    crate::ACCOUNT_PIN_READ_OPERATION,
    crate::HUB_READ_OPERATION,
    crate::HUB_WATCH_OPERATION,
    crate::HUB_SET_OPERATION,
    crate::LEAF_BRIDGE_OPEN_OPERATION,
    crate::SHARING_SET_OPERATION,
    crate::trust_management::SET_CLASS,
    crate::trust_management::SET_PROFILE,
    crate::trust_management::EXPOSE_EDIT,
    crate::runtime::device_access::READ,
    crate::runtime::device_access::WATCH,
    crate::runtime::device_access::PREVIEW,
    crate::runtime::device_access::SAVE,
    crate::runtime::device_access::RESET,
    "fed.effect_status",
    crate::IDENTITY_READ_OPERATION,
    crate::computers_read::OPERATION,
    crate::fleet_carrier::KEYBOOK_READ,
    crate::fleet_carrier::KEYBOOK_WATCH,
    crate::fleet_carrier::REPORT,
    crate::fleet_carrier::REVOKE_SIGN,
    crate::fleet_carrier::DENY_SIGN,
    crate::fleet_carrier::RESYNC,
    crate::fleet_carrier::STATUS,
    crate::fleet_carrier::STATUS_WATCH,
    crate::ACCOUNT_READ_OPERATION,
    crate::PUSH_DEVICE_READ_OPERATION,
    crate::PUSH_TARGETS_READ_OPERATION,
    crate::device_approvals::READ,
    crate::device_approvals::WATCH,
    crate::device_approvals::ANSWER,
    crate::secret_ops::ENROLL,
    crate::secret_ops::LOGIN,
    crate::secret_ops::REMOVE,
    crate::secret_ops::REMOVAL_CANCEL,
    crate::secret_ops::WITHDRAW,
    crate::pair_join::MATERIAL,
    crate::pair_join::PROOFS,
    crate::pair_join::ADOPT,
    crate::pair_join::STATUS,
    crate::pair_join::CANCEL,
    crate::pair_join::ACCEPT_NEW_KEY,
    crate::RENAME_OPERATION,
    crate::DEVICES_READ_OPERATION,
    crate::DEVICE_NAMES_OPERATION,
    crate::DEVICES_WATCH_OPERATION,
    crate::PAIRING_QR_OPEN_OPERATION,
    crate::PAIRING_QR_WATCH_OPERATION,
    crate::PAIRING_QR_CONFIRM_OPERATION,
    crate::PAIRING_QR_CANCEL_OPERATION,
    crate::PAIRING_CANDIDATES_READ_OPERATION,
    crate::PAIRING_CANDIDATES_WATCH_OPERATION,
    crate::UNPAIR_OPERATION,
    crate::PAIRING_COMPUTER_OPEN_OPERATION,
    crate::PAIRING_COMPUTER_WATCH_OPERATION,
    crate::PAIRING_COMPUTER_CONFIRM_OPERATION,
    crate::REMOTE_PAIRING_OPEN_OPERATION,
    crate::APPROVAL_KEY_CONFIRM_OPERATION,
    crate::local_approval_key::REGISTER,
    crate::local_approval_key::STATUS,
    crate::local_approval_key::REMOVE,
    crate::vault_approval_key::REGISTER,
    crate::vault_approval_key::REMOVE,
    crate::tap_key::LOCAL_REGISTER,
    crate::tap_key::LOCAL_STATUS,
    crate::remote_pairing_batch::BATCH_OPEN,
    crate::remote_pairing_batch::BATCH_WATCH,
    crate::remote_pairing_batch::BATCH_CANCEL,
    crate::REMOTE_PAIRING_WATCH_OPERATION,
    crate::REMOTE_PAIRING_CONFIRM_OPERATION,
    crate::REMOTE_PAIRING_CANCEL_OPERATION,
    crate::REMOTE_PAIRING_CANDIDATES_READ_OPERATION,
    crate::REMOTE_PAIRING_PERMISSION_SET_OPERATION,
    crate::INTRODUCE_OPERATION,
    crate::remote_pair_runtime::introduce::ASK_OPERATION,
    crate::VAULT_HOLD_CLEAR_OPERATION,
    crate::PAIRING_CANCEL_OPERATION,
    crate::PUSH_SUBMIT_OPERATION,
    PEER_KEYS_READ_OPERATION,
    crate::PEER_KEYS_WATCH_OPERATION,
    crate::PAIRED_DEVICES_READ_OPERATION,
    crate::PAIRED_DEVICES_WATCH_OPERATION,
    crate::REMOTE_PROVIDERS_READ_OPERATION,
    crate::REMOTE_PROVIDERS_WATCH_OPERATION,
];

/// Health-report key of the Busy gauge this module declares in its manifest.
/// The daemon reads it by this exact name from the top level of the health
/// metrics object and holds a drain open while it is above zero.
pub const LEDGERED_IN_FLIGHT_GAUGE: &str = "ledgered_in_flight";

/// Refusal message for a call that arrived after the daemon's drain notice.
const DRAINING_MESSAGE: &str = "serving module is draining";
/// The longest a call's claim placement may take before it is refused
/// `fed_busy`. Placement runs on the session's frame loop, before admission,
/// so while it waits (for the daemon to create a claim scope, or for another
/// peer's claim work under the shared scope lock) no other frame from that
/// peer is read. Bounding it by the call's own deadline alone would let one
/// slow placement stall the session for minutes. Nothing has run when the
/// budget ends, so the refusal is a never-sent answer the origin may retry.
const CLAIM_PLACEMENT_BUDGET: Duration = Duration::from_secs(5);
/// How many times a pure call classifies its effect before it gives up and
/// answers `fed_dispatch_ambiguous`. Each repeat follows another copy of the
/// effect taking or releasing it while the ledger was being read.
const PURE_CLASSIFY_ATTEMPTS: usize = 3;

/// Process-wide serving drain state, shared by every session's forwarder.
///
/// Before the daemon stops this module it sends a drain notice
/// (`module.draining`). From then on no new inbound call may start, and the
/// ledgered calls already admitted must finish and record their outcome
/// before the module goes. The latch stops the first; the gauge, reported in
/// the health metrics under [`LEDGERED_IN_FLIGHT_GAUGE`], lets the daemon
/// wait for the second.
///
/// Subscriptions are not counted in the gauge, so they never hold the drain
/// open. Each session's subscription relay instead waits on
/// [`ServingDrain::draining`] and ends its subscriptions `draining`.
///
/// One admitted call can be waiting for a person on the calling device. The
/// presence answer and status calls therefore still start, uncounted (see
/// [`answers_presence`]), and that device's presence watch ends only after
/// its last such request.
#[derive(Debug, Default)]
pub struct ServingDrain {
    draining: AtomicBool,
    /// Whether the first drain notice was about a restart. Written once, before
    /// `draining` is set.
    restarting: std::sync::OnceLock<bool>,
    ledgered_in_flight: AtomicU64,
    /// The ledgered dispatches an effect-status query can wait for.
    running_dispatches: Arc<RunningDispatches>,
    /// Woken once, when the latch is set.
    drain_started: tokio::sync::Notify,
    #[cfg(test)]
    completion_changed: tokio::sync::Notify,
    #[cfg(test)]
    latch_probe: StdMutex<Option<Arc<AtomicU64>>>,
}

impl ServingDrain {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Close admission for the rest of this process's life. Returns true only
    /// for the call that set the latch, so the caller can log it once.
    pub fn begin_draining(&self) -> bool {
        self.drain(false)
    }

    /// Like [`Self::begin_draining`], for the daemon's notice with `reason`.
    /// Only the first notice says whether this module comes back.
    pub fn begin_draining_for(&self, reason: &subc_client_rs::RouteCloseReason) -> bool {
        use subc_client_rs::RouteCloseReason;
        self.drain(matches!(
            reason,
            RouteCloseReason::Restart | RouteCloseReason::Reload
        ))
    }

    fn drain(&self, restarting: bool) -> bool {
        let _ = self.restarting.set(restarting);
        let first = !self.draining.swap(true, AtomicOrdering::SeqCst);
        if first {
            self.drain_started.notify_waiters();
        }
        first
    }

    pub fn is_draining(&self) -> bool {
        #[cfg(test)]
        if let Some(probe) = self.latch_probe.lock().unwrap().take() {
            probe.store(self.ledgered_in_flight(), AtomicOrdering::SeqCst);
            self.begin_draining();
        }
        self.draining.load(AtomicOrdering::SeqCst)
    }

    /// Whether this module stops now and the daemon starts it again at once. A
    /// stop without a notice, or for another reason, promises nothing.
    pub fn is_restarting(&self) -> bool {
        self.restarting.get() == Some(&true)
    }

    #[cfg(test)]
    pub(crate) fn begin_drain_at_next_latch_read(&self) -> Arc<AtomicU64> {
        let probe = Arc::new(AtomicU64::new(u64::MAX));
        *self.latch_probe.lock().unwrap() = Some(Arc::clone(&probe));
        probe
    }

    /// Resolves once the drain latch is set, at once if it already is.
    pub async fn draining(&self) {
        loop {
            let started = self.drain_started.notified();
            tokio::pin!(started);
            // Registered before the check, so a latch set in between still
            // wakes this waiter.
            started.as_mut().enable();
            if self.is_draining() {
                return;
            }
            started.await;
        }
    }

    /// Serving-side ledgered dispatches admitted to the ledger whose outcome
    /// has not been recorded (or abandoned) yet. An admission transaction
    /// counts here from the moment it takes its execution slot, before its
    /// admitted row commits, so no admitted row is ever uncounted.
    pub fn ledgered_in_flight(&self) -> u64 {
        self.ledgered_in_flight.load(AtomicOrdering::SeqCst)
    }

    pub(crate) fn running_dispatches(&self) -> &Arc<RunningDispatches> {
        &self.running_dispatches
    }

    pub(crate) fn hold_ledgered(self: &Arc<Self>) -> LedgeredInFlight {
        self.ledgered_in_flight.fetch_add(1, AtomicOrdering::SeqCst);
        #[cfg(test)]
        self.completion_changed.notify_waiters();
        LedgeredInFlight {
            drain: Arc::clone(self),
        }
    }
}

/// One unit of the `ledgered_in_flight` gauge. It is taken when the ledger
/// admission transaction takes its execution slot and released by Drop, so
/// every exit -- recorded, abandoned, refused or rolled back after taking the
/// slot, aborted, or a panicking task -- gives it back.
#[derive(Debug)]
pub(crate) struct LedgeredInFlight {
    drain: Arc<ServingDrain>,
}

impl Drop for LedgeredInFlight {
    fn drop(&mut self) {
        self.drain
            .ledgered_in_flight
            .fetch_sub(1, AtomicOrdering::SeqCst);
        #[cfg(test)]
        self.drain.completion_changed.notify_waiters();
    }
}

/// The loopback route surface the forwarder dispatches to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallSurfaceKind {
    Tool,
    Management,
}

impl CallSurfaceKind {
    fn exposure_axis(self) -> &'static str {
        match self {
            Self::Tool => "tool",
            Self::Management => "operation",
        }
    }
}

/// One call surface's parse+authorize+route behavior (fed-wire §8.3).
pub trait SurfaceDispatch: Send + Sync + 'static {
    /// Strict-parse the body, extract the exposure-check name, re-serialize.
    fn canonicalize(&self, body: &[u8]) -> Result<CanonicalCall, String>;

    /// Check whether this peer may call the given module/name pair on this surface.
    fn exposed(
        &self,
        peer: &Peer,
        module: &str,
        name: &str,
        verified: bool,
        static_expose: &[ExposeEntry],
        org_grant_exposure: Option<&[ExposeEntry]>,
    ) -> bool;
}

/// The v1 tool-call surface.
pub struct ToolSurface;

impl SurfaceDispatch for ToolSurface {
    fn canonicalize(&self, body: &[u8]) -> Result<CanonicalCall, String> {
        canonicalize_call_body(body)
    }

    fn exposed(
        &self,
        peer: &Peer,
        module: &str,
        name: &str,
        verified: bool,
        static_expose: &[ExposeEntry],
        org_grant_exposure: Option<&[ExposeEntry]>,
    ) -> bool {
        peer.exposes_tool(module, name, verified, static_expose, org_grant_exposure)
    }
}

/// The management-call surface (`{method, params}` in fed-wire §8.3).
pub struct ManagementSurface;

impl SurfaceDispatch for ManagementSurface {
    fn canonicalize(&self, body: &[u8]) -> Result<CanonicalCall, String> {
        canonicalize_management_body(body)
    }

    fn exposed(
        &self,
        peer: &Peer,
        module: &str,
        name: &str,
        verified: bool,
        static_expose: &[ExposeEntry],
        org_grant_exposure: Option<&[ExposeEntry]>,
    ) -> bool {
        peer.exposes_operation(module, name, verified, static_expose, org_grant_exposure)
    }
}

/// Outcome of a local loopback dispatch, classified by the production
/// wrapper (fed-wire §8.5 taxonomy).
#[derive(Debug, Clone)]
pub enum DispatchOutcome {
    /// Every attempt is proven never forwarded; ledgered calls persist the
    /// proof before externalizing the sanitized host refusal.
    NotDispatched(String, Option<HostRefusalHint>),
    /// The peer route failed the consumed-service harness fence; nothing was sent.
    NotExposed,
    /// The module answered; bytes and its BINARY flag relay verbatim as `k:"response"`.
    Response { body: Vec<u8>, binary: bool },
    /// The module emitted an Error frame. Bodies relay verbatim unless the
    /// module squats on the reserved `fed_` error-code prefix (§8.5).
    ModuleError(Vec<u8>),
    /// Callosum refused one of its own operations. A loopback module cannot
    /// produce this outcome or send a code in the reserved federation namespace.
    BuiltinError { code: &'static str, message: String },
    BuiltinErrorDetail {
        code: &'static str,
        message: String,
        detail: serde_json::Value,
    },
    /// A target that could not be reached, with no proof covering every
    /// attempt of the call. It is not a non-execution proof: a ledgered call
    /// that ends here is treated as ambiguous, and only a pure call answers
    /// `fed_target_unavailable` (carrying the closed host-refusal hint as its
    /// `detail` when one is present, §8.5). The string detail stays in local
    /// logs. The production dispatcher never returns it today; it reports a
    /// proven refusal as `NotDispatched` and anything else as `Ambiguous`.
    Unavailable(String, Option<HostRefusalHint>),
    /// A local failure that is proven to have happened before execution.
    /// Sanitized to `fed_internal`.
    Internal(String),
    /// Dispatch may have reached the module, but no definitive outcome is known.
    /// This is a non-settling advisory for ledgered effects.
    Ambiguous(String),
}

/// Why the serving host refused the loopback `route.open`, reduced to the
/// closed vocabulary fed-wire §8.5 lets cross the wire on
/// `fed_target_unavailable`.
///
/// Every field is a closed enum rather than a string so that nothing outside
/// the named sets (the host's message, an unprovided capability's name, a
/// reason a newer daemon invents) can be carried by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct HostRefusalHint {
    pub host_refusal: HostRefusalCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_reason: Option<HostRefusalReason>,
}

/// The retryable `route.open` refusal codes a peer may be told about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRefusalCode {
    ModuleWarming,
    ModuleReloading,
    TargetUnavailable,
    ModuleTimeout,
}

impl HostRefusalCode {
    pub fn as_str(self) -> &'static str {
        use subc_protocol::error_codes;
        match self {
            Self::ModuleWarming => error_codes::MODULE_WARMING,
            Self::ModuleReloading => error_codes::MODULE_RELOADING,
            Self::TargetUnavailable => error_codes::TARGET_UNAVAILABLE,
            Self::ModuleTimeout => error_codes::MODULE_TIMEOUT,
        }
    }
}

impl serde::Serialize for HostRefusalCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The not-ready reasons a peer may be told about, only alongside
/// [`HostRefusalCode::ModuleWarming`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRefusalReason {
    DeclaredNotReady,
    RequiredCapabilityUnprovided,
}

impl HostRefusalReason {
    pub fn as_str(self) -> &'static str {
        use subc_control::NotReadyReason;
        match self {
            Self::DeclaredNotReady => NotReadyReason::DECLARED_NOT_READY,
            Self::RequiredCapabilityUnprovided => NotReadyReason::REQUIRED_CAPABILITY_UNPROVIDED,
        }
    }
}

impl serde::Serialize for HostRefusalReason {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The loopback dispatch the forwarder drives. One call = one unary route
/// use. Subscriptions never reach the forwarder: a peer's `subscribe` frames
/// go to the session's `SubscriptionRelay` (`subscription.rs`), which holds
/// them on a separate watch route, and callosum originates none (§8.1).
#[async_trait::async_trait]
pub trait LocalDispatch: Send + Sync + 'static {
    /// A daemon-backed implementation returning true must use the prepared
    /// pin in every local open, including a reopen before a resend.
    fn supports_target_pins(&self) -> bool {
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_claim(
        &self,
        _module: &str,
        _surface: CallSurfaceKind,
        _claim: Option<&Value>,
        _origin: Option<&Value>,
        _max_claims: usize,
        _module_window: usize,
        _pin: Option<&RouteTargetPin>,
    ) -> Result<PreparedDispatch, &'static str> {
        Ok(PreparedDispatch::default())
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_prepared(
        &self,
        effect: &EffectRef,
        module: &str,
        _op: &str,
        surface: CallSurfaceKind,
        body: Vec<u8>,
        framed: bool,
        _prepared: PreparedDispatch,
    ) -> DispatchOutcome {
        self.call(effect, module, surface, body, framed).await
    }
    fn permits_module(&self, module: &str) -> bool {
        !fed_core::profile::CONSUMED_SERVICES.contains(&module)
    }
    /// Recheck operation-level route authority using the current peer identity.
    /// Built-in phone operations are refused unless the dispatch can see
    /// the session's identity and admits it.
    fn permits_call(&self, module: &str, surface: CallSurfaceKind, name: &str) -> bool {
        self.permits_module(module)
            && !crate::consent_key::is_approval_operation(module, surface, name)
            && !phone_switches::is_own_declared_operation_call(module, surface, name)
            && !crate::remote_pairing_batch::offer_operation(module, surface, name)
    }
    /// Execute the (already exposure-checked, canonicalized) body against
    /// the local module. Cancellation of the returned future MUST be safe:
    /// the forwarder drops it when it abandons the dispatch -- a pure call on
    /// deadline, cancel or session close, a ledgered call only at its
    /// `ledger_dispatch_max` bound -- and relays a loopback CANCEL through
    /// [`LocalDispatch::cancel`]. A ledgered call's deadline, cancel or
    /// session close never cancels it: the mutation runs to its own outcome.
    ///
    /// `effect` identifies the call for [`LocalDispatch::cancel`]. The
    /// forwarder runs at most one dispatch per effect at a time.
    ///
    /// `framed` marks a body that is a framed management call (a big-endian
    /// head length, the canonical JSON head, then the raw payload). It must
    /// reach the module as a request with `FLAG_BINARY` set.
    async fn call(
        &self,
        effect: &EffectRef,
        module: &str,
        surface: CallSurfaceKind,
        body: Vec<u8>,
        framed: bool,
    ) -> DispatchOutcome;

    /// Best-effort loopback CANCEL for the abandoned dispatch of `effect`
    /// (§8.4). The forwarder calls it while that call's future is still
    /// alive and drops the future only afterwards, so an implementation can
    /// still reach the pending request. An effect with no pending call is a
    /// no-op.
    async fn cancel(&self, effect: &EffectRef);
}

/// Placement is held through dispatch and settlement, including route binding.
#[derive(Default, Clone)]
pub struct PreparedDispatch {
    pub(crate) timings: Option<crate::subc::PeerDispatchTimings>,
    pub(crate) declaration_fence: Option<crate::runtime::DeclarationFence>,
    /// Absent for in-process operations and callers outside the unary relay.
    pub(crate) relay_target: Option<RelayTarget>,
    /// Outer absence means no claim or origin was placed. Inner absence means
    /// a claim or origin was placed while the target was absent from the catalog.
    pub(crate) provider_registration: Option<Option<crate::subc::FederatedProviderRegistration>>,
    pub(crate) selector: Option<subc_protocol::scope::ScopeSelector>,
    pub(crate) _lease: Option<Arc<dyn Send + Sync>>,
    pub(crate) _scope_guard: Option<Arc<InboundDispatchGuard>>,
}

#[derive(Clone)]
pub(crate) enum RelayTarget {
    Pinned(RouteTargetPin),
    /// Sent once, recorded in the ledger first: the daemon has no pins, the
    /// daemon doesn't supervise the module, or a declared change goes to a
    /// module that is restarting.
    Unpinned,
    /// A read of a module the daemon lists without a process, because it is
    /// restarting. It waits for one and is never sent unpinned.
    Restarting,
}

impl RelayTarget {
    pub(crate) fn pin(&self) -> Option<&RouteTargetPin> {
        match self {
            Self::Pinned(pin) => Some(pin),
            Self::Unpinned | Self::Restarting => None,
        }
    }
}

struct CheckedCall {
    surface: CallSurfaceKind,
    canonical: CanonicalCall,
    relay_target: Option<RelayTarget>,
}

/// Ledger admission decision for one inbound call (fed-wire §8.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionDecision {
    Admit,
    Refuse {
        code: &'static str,
        message: String,
    },
    ReplayRecorded {
        kind: &'static str,
        body: Vec<u8>,
        binary: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedAdmissionResult {
    pub decision: AdmissionDecision,
    pub committed: bool,
}

/// Effect metadata shared by admission and settlement without the request body.
#[derive(Debug, Clone)]
pub struct CallMeta {
    pub effect: EffectRef,
    /// Canonical replay metadata: the claim, or the claim and call origin together.
    pub on_behalf_of: Option<Value>,
    pub mutating: Option<bool>,
    pub confirmed_watermark: Option<EffectRef>,
}

impl From<&InboundCall> for CallMeta {
    fn from(call: &InboundCall) -> Self {
        Self {
            effect: call.effect.clone(),
            on_behalf_of: crate::claims::replay_identity(
                call.on_behalf_of.clone(),
                call.origin.as_ref(),
            ),
            mutating: call.mutating,
            confirmed_watermark: call.confirmed_watermark.clone(),
        }
    }
}

/// Admission policy for ring-backed pure calls and transactional ledgered calls.
pub trait EffectAdmission: Send + Sync + 'static {
    /// Read the ledger and fences without admitting or reserving execution.
    /// Ledger and ring policies override this read-only preflight. Calling
    /// `admit` here would duplicate its synchronization or reservation work.
    fn lookup(&self, _peer_fp: &str, _call: &CallMeta, _ledgered: bool) -> AdmissionDecision {
        AdmissionDecision::Admit
    }
    /// Atomically record non-dispatch and its audit. An unsupported policy
    /// fails closed rather than letting a caller retry an unrecorded proof.
    fn not_dispatched_audited(
        &self,
        _peer_fp: &str,
        _call: &CallMeta,
        _audit: &[AuditEvent],
    ) -> Result<(), String> {
        Err("admission policy cannot persist non-dispatch".to_string())
    }
    /// Peer-scoped authority for pure reservations and settled effects.
    fn effect_registry(&self) -> Arc<EffectRegistry>;

    /// Classify a pure call without durable writes.
    fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision;

    /// Run the ledgered classification and durable admission transaction. The
    /// closure is invoked only after dedup and quota checks have passed.
    fn admit_ledgered(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        _reservation_bytes: u64,
        _try_acquire: &mut dyn FnMut() -> bool,
    ) -> Result<TypedAdmissionResult, String> {
        match self.admit(peer_fp, call) {
            AdmissionDecision::Admit => Err(
                "admission policy does not implement transactional ledger admission".to_string(),
            ),
            decision => Ok(TypedAdmissionResult {
                decision,
                committed: false,
            }),
        }
    }

    /// Queue a definitive orphan for release in the next existing ledger transaction.
    ///
    /// `false` means the orphan queue refused the batch (it is tier 2 in
    /// `lock_poison`). The caller still hands its terminal to the peer; the
    /// durable admitted rows stay, and recovery releases them through a later
    /// ledger transaction, so nothing is recorded as sent.
    fn abandon_admitted(&self, _peer_fp: &str, _effect: &EffectRef) -> bool {
        true
    }

    /// Durable settlement before the forwarder can externalize a terminal.
    /// The forwarder calls it only for ledgered calls: a pure call's terminal
    /// settles in the peer's [`EffectRegistry`] through the call's
    /// reservation, never through this.
    fn settle(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        outcome_kind: &str,
        body: &[u8],
        binary: bool,
    ) -> Result<(), String>;

    /// [`EffectAdmission::settle`] with the call's audit rows. A policy that can
    /// write them in the settlement's own commit does so and returns `true`.
    /// `false` means none of them were written and the caller appends them.
    /// On an error nothing in `audit` was written either.
    fn settle_audited(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        outcome_kind: &str,
        body: &[u8],
        binary: bool,
        _audit: &[AuditEvent],
    ) -> Result<bool, String> {
        self.settle(peer_fp, call, outcome_kind, body, binary)
            .map(|()| false)
    }
}

/// One terminal (or, later, interim) frame the forwarder asks the session
/// layer to send. `kind`/`binary`/`last` map onto the §8.5 header.
#[derive(Clone)]
pub struct OutboundCallFrame {
    pub effect: EffectRef,
    pub kind: &'static str,
    pub body: Vec<u8>,
    /// The module's raw-body declaration; errors and omitted bodies are never binary.
    pub binary: bool,
    /// A replay omitted its stored body because the current peer cap is smaller.
    pub body_omitted: bool,
    /// Keeps the inbound-dispatch guard alive until the session command is queued,
    /// so membership drain cannot finish before the terminal handoff.
    pub(crate) wire_handoff: Option<Arc<InboundDispatchGuard>>,
    /// The audit row that must be durable before this frame is sent. Such a
    /// frame goes through the session's audit queue, which writes the row and
    /// then sends the frame; `None` for a frame with no row of its own.
    pub(crate) pending_audit: Option<Box<AuditEvent>>,
}

impl std::fmt::Debug for OutboundCallFrame {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OutboundCallFrame")
            .field("effect", &self.effect)
            .field("kind", &self.kind)
            .field("body", &self.body)
            .field("binary", &self.binary)
            .field("body_omitted", &self.body_omitted)
            .finish_non_exhaustive()
    }
}

impl PartialEq for OutboundCallFrame {
    fn eq(&self, other: &Self) -> bool {
        self.effect == other.effect
            && self.kind == other.kind
            && self.body == other.body
            && self.binary == other.binary
            && self.body_omitted == other.body_omitted
    }
}

impl Eq for OutboundCallFrame {}

impl OutboundCallFrame {
    fn error(effect: &EffectRef, code: &str, message: &str) -> Self {
        Self {
            effect: effect.clone(),
            kind: "error",
            body: serde_json::to_vec(&serde_json::json!({
                "code": code,
                "message": message,
            }))
            .expect("error body serialization cannot fail"),
            binary: false,
            body_omitted: false,
            wire_handoff: None,
            pending_audit: None,
        }
    }

    pub(crate) fn with_wire_handoff(mut self, guard: Option<InboundDispatchGuard>) -> Self {
        self.wire_handoff = guard.map(Arc::new);
        self
    }

    fn with_pending_audit(mut self, event: AuditEvent) -> Self {
        self.pending_audit = Some(Box::new(event));
        self
    }

    /// Whether this frame carries an audit row that must be written first.
    pub(crate) fn needs_audit(&self) -> bool {
        self.pending_audit.is_some()
    }
}

/// A peer-static-key execution budget shared by every session forwarder.
///
/// Tokio's semaphore owns the usable permits. The small synchronous state only
/// tracks resize debt so a lower primary-session limit can grandfather permits
/// that are already held without allowing new dispatches above the new limit.
///
/// THIS BUDGET SIZES CALLS THAT END. Every holder is a dispatch running against
/// a deadline, so a permit is short-lived and the capacity bounds concurrency
/// rather than lifetime. A HELD-OPEN CALL BREAKS THAT ASSUMPTION AND MUST NOT
/// TAKE A PERMIT FROM HERE: it holds one for the life of a subscription, so N
/// of them permanently remove N slots from a budget whose default is 64, and
/// the surface answers `fed_busy` to every ordinary call after that. The
/// failure is a whole-surface outage caused by clients doing exactly what the
/// feature invited, and it is not observable in testing at low N -- it arrives
/// when the Nth phone subscribes.
///
/// That is why subscriptions (fed-wire §8.9, the `subscribe-v1` feature) have
/// their own limits rather than a larger number here: `max_subscriptions` per
/// peer, a capped dedicated watch route per module, and their own open-rate
/// bucket. None of them takes an `ExecutionBudget` permit. Raising this
/// capacity instead would only trade the outage for a slower one, with unary
/// traffic sharing a pool with holders that never return.
pub(crate) struct ExecutionBudget {
    slots: Arc<Semaphore>,
    resize: StdMutex<ExecutionResize>,
}

struct ExecutionResize {
    target_capacity: usize,
    semaphore_capacity: usize,
    share_permits: usize,
}

impl ExecutionBudget {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            slots: Arc::new(Semaphore::new(capacity)),
            resize: StdMutex::new(ExecutionResize {
                target_capacity: capacity,
                semaphore_capacity: capacity,
                share_permits: 0,
            }),
        })
    }

    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<ExecutionPermit> {
        let _resize = self.resize.lock().unwrap_or_else(|p| p.into_inner());
        Arc::clone(&self.slots)
            .try_acquire_owned()
            .ok()
            .map(|permit| ExecutionPermit {
                budget: Arc::clone(self),
                permit: Some(permit),
                share: false,
            })
    }

    pub(crate) fn try_acquire_share(self: &Arc<Self>) -> Option<ExecutionPermit> {
        let mut resize = self.resize.lock().unwrap_or_else(|p| p.into_inner());
        if self.slots.available_permits() < 2
            || resize.share_permits >= fed_core::share::SHARE_PERMITS_MAX
        {
            return None;
        }
        let permit = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        resize.share_permits += 1;
        Some(ExecutionPermit {
            budget: Arc::clone(self),
            permit: Some(permit),
            share: true,
        })
    }

    pub(crate) fn resize(&self, capacity: usize) {
        let mut resize = self.resize.lock().unwrap_or_else(|p| p.into_inner());
        resize.target_capacity = capacity;
        if capacity < resize.semaphore_capacity {
            let requested = resize.semaphore_capacity - capacity;
            let forgotten = self.slots.forget_permits(requested);
            resize.semaphore_capacity -= forgotten;
        } else if capacity > resize.semaphore_capacity {
            let added = capacity - resize.semaphore_capacity;
            self.slots.add_permits(added);
            resize.semaphore_capacity = capacity;
        }
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.slots.available_permits()
    }
}

pub(crate) struct ExecutionPermit {
    budget: Arc<ExecutionBudget>,
    permit: Option<OwnedSemaphorePermit>,
    share: bool,
}

impl Drop for ExecutionPermit {
    fn drop(&mut self) {
        let mut resize = self.budget.resize.lock().unwrap_or_else(|p| p.into_inner());
        if self.share {
            resize.share_permits -= 1;
        }
        if let Some(permit) = self.permit.take() {
            if resize.semaphore_capacity > resize.target_capacity {
                permit.forget();
                resize.semaphore_capacity -= 1;
            } else {
                drop(permit);
            }
        }
    }
}

enum PrecommitPhase {
    Classifying,
    Acquired(AdmissionSlot),
    Committed(AdmissionSlot),
    Transferred,
    /// The call stopped waiting. A release while the transaction held its
    /// slot gives the execution permit back at once but keeps the drain
    /// unit here: the transaction may still commit an admitted row, which a
    /// drain must count until it is rolled back or recorded as never
    /// dispatched.
    Released(Option<LedgeredInFlight>),
    Failed,
}

/// What `PrecommitState::commit` found.
enum PrecommitCommit {
    /// The call is still waiting and will promote the row.
    Owned,
    /// The call stopped waiting first; nothing will promote the row. The
    /// drain unit kept at release, if any, is handed to the admission thread
    /// to hold until the row is settled.
    Released(Option<LedgeredInFlight>),
}

/// Whether a call answers a person's confirmation, or asks if one is still
/// open. A drain waits for admitted changes, and such a change can be waiting
/// for exactly this answer, so refusing it would hold the drain open until its
/// limit. Answering starts no module work and can only finish what was already
/// admitted.
fn answers_presence(module: &str, surface: CallSurfaceKind, name: &str) -> bool {
    module == crate::consent_key::MODULE
        && surface == CallSurfaceKind::Management
        && matches!(
            name,
            crate::presence::ANSWER | crate::presence::REQUEST_STATUS
        )
}

/// What a ledgered admission holds from the moment its transaction takes an
/// execution slot: the slot, and one unit of the drain gauge. Both are taken
/// together inside the admission transaction, before it commits, so the gauge
/// already counts the call when its admitted row becomes durable. Taking the
/// unit later, on the async side after the commit, left a window in which a
/// drain could read the gauge as zero while an admitted row existed.
///
/// `None` for a call the drain neither refuses nor waits for.
struct AdmissionSlot {
    permit: ExecutionPermit,
    ledgered: Option<LedgeredInFlight>,
}

struct PrecommitState {
    phase: StdMutex<PrecommitPhase>,
}

impl PrecommitState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            phase: StdMutex::new(PrecommitPhase::Classifying),
        })
    }

    fn acquire(&self, slot: AdmissionSlot) -> bool {
        let Ok(mut phase) = self.phase.lock() else {
            return false;
        };
        if matches!(*phase, PrecommitPhase::Classifying) {
            *phase = PrecommitPhase::Acquired(slot);
            true
        } else {
            false
        }
    }

    /// Reports whether the call released the slot before commit.
    fn commit(&self) -> Result<PrecommitCommit, &'static str> {
        let mut phase = self
            .phase
            .lock()
            .map_err(|_| "precommit phase is poisoned")?;
        match std::mem::replace(&mut *phase, PrecommitPhase::Failed) {
            PrecommitPhase::Acquired(slot) => {
                *phase = PrecommitPhase::Committed(slot);
                Ok(PrecommitCommit::Owned)
            }
            PrecommitPhase::Released(ledgered) => {
                *phase = PrecommitPhase::Released(None);
                Ok(PrecommitCommit::Released(ledgered))
            }
            other => {
                // Do not panic while holding the phase or make an unexpected
                // slot transferable. Drop any such slot outside the lock.
                drop(phase);
                drop(other);
                Err("admission committed without an acquired execution permit")
            }
        }
    }

    fn fail(&self) {
        let Ok(mut phase) = self.phase.lock() else {
            return;
        };
        match std::mem::replace(&mut *phase, PrecommitPhase::Failed) {
            PrecommitPhase::Acquired(slot) | PrecommitPhase::Committed(slot) => {
                drop(phase);
                drop(slot);
            }
            PrecommitPhase::Transferred => *phase = PrecommitPhase::Transferred,
            // The transaction failed or rolled back after its call was
            // released, so no admitted row needs the kept drain unit.
            PrecommitPhase::Released(ledgered) => {
                *phase = PrecommitPhase::Released(None);
                drop(phase);
                drop(ledgered);
            }
            PrecommitPhase::Classifying | PrecommitPhase::Failed => {}
        }
    }

    /// Release the slot. A committed row that lost its only possible
    /// dispatcher hands its slot back, so the caller can keep the slot's
    /// drain-gauge unit until it has settled the row. A slot whose
    /// transaction has not committed yet gives its execution permit back at
    /// once, and its drain unit stays with the transaction until it rolls
    /// back or records the row as never dispatched. Once released, `transfer`
    /// can never succeed, so no dispatch can start for this admission
    /// afterwards.
    fn release_committed(&self) -> Option<AdmissionSlot> {
        let Ok(mut phase) = self.phase.lock() else {
            // An unreadable phase cannot prove that the committed admission
            // lost its dispatcher. Leave the ledger row alone; the slot is
            // dropped with the precommit state.
            return None;
        };
        match std::mem::replace(&mut *phase, PrecommitPhase::Released(None)) {
            PrecommitPhase::Committed(slot) => Some(slot),
            PrecommitPhase::Acquired(AdmissionSlot { permit, ledgered }) => {
                *phase = PrecommitPhase::Released(ledgered);
                drop(phase);
                drop(permit);
                None
            }
            PrecommitPhase::Transferred => {
                *phase = PrecommitPhase::Transferred;
                None
            }
            PrecommitPhase::Released(ledgered) => {
                *phase = PrecommitPhase::Released(ledgered);
                None
            }
            PrecommitPhase::Classifying | PrecommitPhase::Failed => None,
        }
    }

    fn transfer(&self) -> Option<AdmissionSlot> {
        let mut phase = self.phase.lock().ok()?;
        match std::mem::replace(&mut *phase, PrecommitPhase::Failed) {
            PrecommitPhase::Committed(slot) => {
                *phase = PrecommitPhase::Transferred;
                Some(slot)
            }
            other => {
                *phase = other;
                None
            }
        }
    }
}

struct PrecommitFailureGuard {
    state: Arc<PrecommitState>,
    armed: bool,
}

impl PrecommitFailureGuard {
    fn new(state: Arc<PrecommitState>) -> Self {
        Self { state, armed: true }
    }

    fn committed(&mut self) {
        self.armed = false;
    }
}

impl Drop for PrecommitFailureGuard {
    fn drop(&mut self) {
        if self.armed {
            self.state.fail();
        }
    }
}

struct PendingOwnerGuard {
    /// Dropped with the guard; other clones keep the registry entry until
    /// the admission thread and any never-dispatched write have finished.
    hold: Option<Arc<LedgeredHold>>,
    admission: Arc<dyn EffectAdmission>,
    peer_fp: String,
    effect: EffectRef,
    precommit: Arc<PrecommitState>,
    transferred: bool,
    /// Set while a release would prove the call never ran: from the start of
    /// the admission wait until promotion. A committed row released in that
    /// span is recorded as never dispatched; one released on an internal
    /// failure stays outcome-unknown.
    released_unrun: Option<ReleasedCall>,
}

impl PendingOwnerGuard {
    fn transferred(&mut self) {
        self.transferred = true;
    }
}

impl Drop for PendingOwnerGuard {
    fn drop(&mut self) {
        if self.transferred {
            return;
        }
        let hold = self.hold.take();
        let Some(AdmissionSlot { permit, ledgered }) = self.precommit.release_committed() else {
            return;
        };
        drop(permit);
        // A panic is treated as a crash: nothing more is written, and the row
        // stays for reconciliation as outcome-unknown.
        let released = self
            .released_unrun
            .take()
            .filter(|_| !std::thread::panicking());
        match (released, tokio::runtime::Handle::try_current()) {
            (Some(released), Ok(_)) => {
                let admission = Arc::clone(&self.admission);
                let peer_fp = self.peer_fp.clone();
                // Detached: the proof is written after the refusal returns. The
                // gauge unit is held until it is, so a drain waits for it.
                drop(crate::blocking::start_blocking(
                    "ledger non-dispatch proof",
                    move || {
                        let _ledgered = ledgered;
                        released.record_not_dispatched(admission.as_ref(), &peer_fp);
                        drop(hold);
                    },
                ));
            }
            _ => {
                drop(ledgered);
                self.admission.abandon_admitted(&self.peer_fp, &self.effect);
            }
        }
    }
}

/// A ledgered call whose admitted row may outlive the call without a
/// dispatch, with what its never-dispatched record needs.
#[derive(Clone)]
struct ReleasedCall {
    call: CallMeta,
    module: String,
    tool: String,
    started: tokio::time::Instant,
}

impl ReleasedCall {
    /// Record the admitted row as never dispatched, with its audit row, in one
    /// transaction. Callers reach here only after the row's sole owner gave
    /// it up before promotion, and promotion is the only way to dispatch a
    /// row, so nothing can run it afterwards. If the write fails, the row
    /// stays admitted (outcome unknown) and its reservation is queued for
    /// release.
    fn record_not_dispatched(&self, admission: &dyn EffectAdmission, peer_fp: &str) {
        let audit = settled_audit_event(
            peer_fp,
            &self.call.effect,
            &self.module,
            &self.tool,
            ("not_dispatched", None),
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        if let Err(error) = admission.not_dispatched_audited(peer_fp, &self.call, &[audit]) {
            tracing::warn!(target: "forwarder", effect_id = %self.call.effect, %error,
                "a released call keeps an unknown outcome in the call ledger");
            log_refused_abandon(
                admission.abandon_admitted(peer_fp, &self.call.effect),
                &self.call.effect,
            );
        }
    }
}

/// The orphan queue refused a release (tier 2 in `lock_poison`). The terminal
/// still reaches the peer and the admitted row stays durable, so this is a log
/// line, not an error the caller acts on.
fn log_refused_abandon(queued: bool, effect: &EffectRef) {
    if !queued {
        tracing::error!(target: "forwarder", effect_id = %effect,
            "the queue of the call ledger refused to release a call");
    }
}

/// The local catalog a forwarder from the test-only constructors starts with.
/// It names, as pure operations, every module and operation those tests call,
/// so a declared-pure call passes the mutability check as it would against a
/// daemon that published these modules. Tests about the catalog build their
/// forwarder with their own catalog instead.
#[cfg(test)]
fn test_constructor_catalog() -> crate::subc::LocalCatalog {
    use fed_core::catalog::{
        LocalModule, LocalTool, ManagementOp, ManagementSurface, WireConcurrency,
    };
    let module = |id: &str, tools: &[&str], operations: &[&str]| LocalModule {
        module_id: id.to_string(),
        management_concurrency: WireConcurrency::Serial,
        operation_payload: Default::default(),
        operation_delivery: Default::default(),
        module_version: "1.0.0".to_string(),
        concurrency: None,
        tools: tools
            .iter()
            .map(|name| LocalTool {
                name: (*name).to_string(),
                description: None,
                execution_mode: WireExecutionMode::Pure,
                schema: serde_json::json!({"type": "object"}),
            })
            .collect(),
        management: (!operations.is_empty()).then(|| ManagementSurface {
            operations: operations
                .iter()
                .map(|name| ManagementOp {
                    payload_max_bytes: None,
                    name: (*name).to_string(),
                    kind: WireOpKind::Query,
                })
                .collect(),
            config_schema: serde_json::json!({"type": "object"}),
        }),
    };
    crate::subc::LocalCatalog {
        outbound_projection_revision: None,
        sharing: Default::default(),
        phone_declarations: Default::default(),
        operation_metadata: Default::default(),
        drain_offers: None,
        generation: 1,
        modules: vec![
            module("stub", &["stub_echo"], &["usage.get", "private_op"]),
            module("quota", &["read"], &["usage.get", "usage.set"]),
            module("remote", &["pure", "mutate"], &[]),
            module("demo", &["run"], &[]),
            module("m", &[], &["x"]),
            module("org-only", &["read"], &[]),
            // Modules the tests drive through a scripted daemon.
            module("cancel-propagation-module", &["stub_echo"], &[]),
            module("route-close-callsite-771902", &["stub_echo"], &[]),
            module("callosum", &[], &["callosum.health", "fed.effect_status"]),
            module(
                "claustrum",
                &[],
                [
                    ["credential.public_key", "secret.unlisted", "secret.home"].as_slice(),
                    fed_core::profile::PHONE_VAULT_OPERATIONS,
                ]
                .concat()
                .as_slice(),
            ),
        ],
    }
    .with_test_registrations()
}

/// A catalog stream holding [`test_constructor_catalog`], for tests that build
/// a forwarder with the production constructor but are not about the catalog.
#[cfg(test)]
pub(crate) fn test_catalog_watch() -> watch::Receiver<CatalogWatchValue> {
    watch::channel(Some(Ok(Arc::new(test_constructor_catalog())))).1
}

/// Test hook that parks a forwarder just before it queues an inline
/// terminal, so a test can observe the moment between deciding and sending.
#[cfg(test)]
pub(crate) struct TestInlineOutputWait {
    pub(crate) entered: tokio::sync::oneshot::Sender<()>,
    pub(crate) release: tokio::sync::oneshot::Receiver<()>,
}

/// One session's serving forwarder. The execution budget, unlike this
/// forwarder, is shared across every session for the authenticated peer key.
pub struct Forwarder<D> {
    dispatch: Arc<D>,
    admission: Arc<dyn EffectAdmission>,
    /// The peer-wide owner of every effect id, shared by all of the peer's
    /// sessions; this session's calls are registered under `session_owner`.
    effect_registry: Arc<EffectRegistry>,
    session_owner: SessionOwner,
    store: Arc<FedStore>,
    peer_fingerprint: String,
    execution_budget: Arc<ExecutionBudget>,
    ledger_dispatch_max: Duration,
    effects_v1: bool,
    /// Whether this session's hellos carried the second key exchange. False
    /// until the session says otherwise, so an operation that needs it fails
    /// closed.
    quantum_safe: bool,
    peer_max_body_bytes: u64,
    /// Live receiver from `Shared::catalog_tx`. Each call borrows the latest
    /// local daemon catalog rather than trusting the peer's possibly stale snapshot.
    local_catalog_rx: watch::Receiver<CatalogWatchValue>,
    out: mpsc::Sender<OutboundCallFrame>,
    /// Writes the audit rows of refusals, replays and pure-call terminals
    /// that keep a row of their own, then sends their frames (see
    /// `audit_queue`). Started on first use, inside the session's runtime.
    audit_queue: std::sync::OnceLock<mpsc::Sender<AuditJob>>,
    shutdown: CancellationToken,
    /// Present for production sessions. Unit-only constructors intentionally
    /// omit the runtime authority and use the supplied static snapshot.
    authority: Option<Arc<PeerAdmission>>,
    /// Process-wide drain latch and ledgered in-flight gauge. Production
    /// sessions install the one shared by the whole process; a forwarder
    /// built without it has its own, which never drains.
    drain: Arc<ServingDrain>,
    #[cfg(test)]
    inline_output_wait: Arc<StdMutex<Option<TestInlineOutputWait>>>,
    /// Parks the next call inside the final-start fence, so a test can let
    /// the call's deadline pass while that fence is slow.
    #[cfg(test)]
    final_start_wait: Arc<StdMutex<Option<TestInlineOutputWait>>>,
    #[cfg(test)]
    output_attempt_order: Arc<StdMutex<Vec<u64>>>,
}

/// A call refused before any admission state exists: the name to audit
/// (empty when the body never yielded one), the refusal code and its message,
/// and a framed call's payload length once it is known.
struct PreAdmissionRefusal {
    name: String,
    code: &'static str,
    message: String,
    payload_len: Option<usize>,
}

impl PreAdmissionRefusal {
    fn new(name: &str, code: &'static str, message: &str) -> Self {
        Self {
            name: name.to_string(),
            code,
            message: message.to_string(),
            payload_len: None,
        }
    }

    fn with_payload_len(mut self, payload_len: usize) -> Self {
        self.payload_len = Some(payload_len);
        self
    }
}

/// A cause the last check before a call starts proved itself, named in `detail.reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FinalStartRefusalReason {
    VaultHold,
    LinkNotQuantumSafe,
}

impl FinalStartRefusalReason {
    /// The value of `detail.reason`, if the code doesn't already say it all.
    fn wire_name(self) -> Option<&'static str> {
        match self {
            Self::VaultHold => Some("vault_hold"),
            Self::LinkNotQuantumSafe => None,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::VaultHold => VAULT_HOLD_MESSAGE,
            Self::LinkNotQuantumSafe => LINK_NOT_QUANTUM_SAFE_MESSAGE,
        }
    }
}

/// A refusal from the last check before a call starts on the module. Only a
/// vault hold that check read as set carries a reason; a lock, store or task
/// failure also fails closed with plain `fed_not_exposed`, because then nobody
/// knows whether the hold is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FinalStartRefusal {
    code: &'static str,
    reason: Option<FinalStartRefusalReason>,
}

impl FinalStartRefusal {
    fn plain(code: &'static str) -> Self {
        Self { code, reason: None }
    }

    fn vault_hold() -> Self {
        Self {
            code: "fed_not_exposed",
            reason: Some(FinalStartRefusalReason::VaultHold),
        }
    }

    fn link_not_quantum_safe() -> Self {
        Self {
            code: FED_LINK_NOT_QUANTUM_SAFE,
            reason: Some(FinalStartRefusalReason::LinkNotQuantumSafe),
        }
    }
}

/// What an admitted call's dispatch task takes from its session.
struct DispatchTask<D> {
    dispatch: Arc<D>,
    prepared: PreparedDispatch,
    admission: Arc<dyn EffectAdmission>,
    /// A ledgered call's registry entry, ended once its row says what
    /// happened; pure calls hold their reservation instead.
    registry_hold: Option<Arc<LedgeredHold>>,
    out: mpsc::Sender<OutboundCallFrame>,
    /// Where the terminal goes when it carries an audit row of its own.
    audit_queue: mpsc::Sender<AuditJob>,
    #[cfg(test)]
    output_attempt_order: Arc<StdMutex<Vec<u64>>>,
    shutdown: CancellationToken,
    drain: Arc<ServingDrain>,
    store: Arc<FedStore>,
    peer_fingerprint: String,
    effect: EffectRef,
    module: String,
    call_name: String,
    call_meta: CallMeta,
    surface_kind: CallSurfaceKind,
    /// The canonical body, exactly as it was checked.
    body: Vec<u8>,
    /// The raw payload length of a framed call, `None` for a JSON call. Audit
    /// rows record this length and never the payload itself.
    payload_len: Option<usize>,
    cancel: CancellationToken,
    /// What is left of the call's deadline budget when the task starts.
    deadline: Duration,
    /// When the session received the call; audit durations run from here.
    started: tokio::time::Instant,
    peer_max_body_bytes: u64,
    /// Held until the terminal is queued, so a membership drain cannot
    /// finish before the terminal reaches the session.
    final_start_guard: Option<InboundDispatchGuard>,
    /// Set for a read of a restarting module, which waits before it is sent.
    restart_wait: Option<RestartWait<D>>,
}

/// An inbound `call` as the session layer hands it over.
#[derive(Debug, Clone)]
pub struct InboundCall {
    pub effect: EffectRef,
    pub on_behalf_of: Option<Value>,
    pub origin: Option<Value>,
    pub peer_call_origin_v1: bool,
    pub module: String,
    pub surface: CallSurface,
    pub mutating: Option<bool>,
    pub confirmed_watermark: Option<EffectRef>,
    pub peer_mgmt_v1: bool,
    pub(crate) authority_snapshot: DispatchAuthoritySnapshot,
    pub deadline_ms: u64,
    /// The header's `framed: true`. The session refuses a framed call it did
    /// not negotiate before the forwarder sees it.
    pub framed: bool,
    pub body: Vec<u8>,
}

impl InboundCall {
    /// A refusal can precede body validation. Read only the operation name for
    /// the log; do not canonicalize or copy the body or its framed payload.
    pub(crate) fn operation_for_refusal_log(&self) -> Option<String> {
        #[derive(serde::Deserialize)]
        struct OperationName {
            name: Option<String>,
            method: Option<String>,
        }

        let operation = match (&self.surface, self.framed) {
            (CallSurface::Management, true) => subc_protocol::framed_body::decode(&self.body)
                .ok()?
                .0
                .get("method")?
                .as_str()?
                .to_owned(),
            (CallSurface::Management, false) => {
                serde_json::from_slice::<OperationName>(&self.body)
                    .ok()?
                    .method?
            }
            (CallSurface::Tool, false) => {
                serde_json::from_slice::<OperationName>(&self.body)
                    .ok()?
                    .name?
            }
            _ => return None,
        };
        valid_operation_name(&operation).then_some(operation)
    }
}

impl<D: LocalDispatch> Forwarder<D> {
    /// A forwarder with its own execution budget and no runtime authority,
    /// for tests. Production sessions use
    /// [`Forwarder::with_execution_budget_and_authority`].
    // Each argument is an independently configured serving boundary; grouping
    // them would hide which negotiated values are bound to this forwarder.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        dispatch: Arc<D>,
        admission: Arc<dyn EffectAdmission>,
        store: Arc<FedStore>,
        peer_fingerprint: String,
        max_in_flight: usize,
        ledger_dispatch_max: Duration,
        effects_v1: bool,
        peer_max_body_bytes: u64,
        out: mpsc::Sender<OutboundCallFrame>,
    ) -> Self {
        Self::with_execution_budget(
            dispatch,
            admission,
            store,
            peer_fingerprint,
            ExecutionBudget::new(max_in_flight),
            ledger_dispatch_max,
            effects_v1,
            peer_max_body_bytes,
            out,
        )
    }

    /// A forwarder sharing `execution_budget` but with no runtime authority,
    /// for tests.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_execution_budget(
        dispatch: Arc<D>,
        admission: Arc<dyn EffectAdmission>,
        store: Arc<FedStore>,
        peer_fingerprint: String,
        execution_budget: Arc<ExecutionBudget>,
        ledger_dispatch_max: Duration,
        effects_v1: bool,
        peer_max_body_bytes: u64,
        out: mpsc::Sender<OutboundCallFrame>,
    ) -> Self {
        Self::with_execution_budget_and_authority(
            dispatch,
            admission,
            store,
            peer_fingerprint,
            execution_budget,
            ledger_dispatch_max,
            effects_v1,
            peer_max_body_bytes,
            None,
            test_catalog_watch(),
            out,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_execution_budget_and_authority(
        dispatch: Arc<D>,
        admission: Arc<dyn EffectAdmission>,
        store: Arc<FedStore>,
        peer_fingerprint: String,
        execution_budget: Arc<ExecutionBudget>,
        ledger_dispatch_max: Duration,
        effects_v1: bool,
        peer_max_body_bytes: u64,
        authority: Option<Arc<PeerAdmission>>,
        local_catalog_rx: watch::Receiver<CatalogWatchValue>,
        out: mpsc::Sender<OutboundCallFrame>,
    ) -> Self {
        let effect_registry = admission.effect_registry();
        let session_owner = effect_registry.new_owner();
        Self {
            dispatch,
            admission,
            effect_registry,
            session_owner,
            store,
            peer_fingerprint,
            execution_budget,
            ledger_dispatch_max,
            effects_v1,
            quantum_safe: false,
            peer_max_body_bytes,
            local_catalog_rx,
            out,
            audit_queue: std::sync::OnceLock::new(),
            shutdown: CancellationToken::new(),
            authority,
            drain: ServingDrain::new(),
            #[cfg(test)]
            inline_output_wait: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            final_start_wait: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            output_attempt_order: Arc::new(StdMutex::new(Vec::new())),
        }
    }

    /// Share the process's drain state, so the daemon's drain notice closes
    /// this forwarder's admission and its ledgered dispatches count toward the
    /// gauge the daemon waits on.
    pub(crate) fn with_serving_drain(mut self, drain: Arc<ServingDrain>) -> Self {
        self.drain = drain;
        self
    }

    /// Whether the session's hellos carried the second key exchange.
    pub(crate) fn with_quantum_safe_link(mut self, quantum_safe: bool) -> Self {
        self.quantum_safe = quantum_safe;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_output_attempt_order(mut self, attempts: Arc<StdMutex<Vec<u64>>>) -> Self {
        self.output_attempt_order = attempts;
        self
    }

    #[cfg(test)]
    pub(crate) fn install_inline_output_wait(&self, wait: TestInlineOutputWait) {
        *self
            .inline_output_wait
            .lock()
            .expect("inline output wait lock poisoned") = Some(wait);
    }

    #[cfg(test)]
    pub(crate) async fn wait_before_inline_output(&self) {
        let wait = self
            .inline_output_wait
            .lock()
            .expect("inline output wait lock poisoned")
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn install_final_start_wait(&self, wait: TestInlineOutputWait) {
        *self
            .final_start_wait
            .lock()
            .expect("final start wait lock poisoned") = Some(wait);
    }

    pub(crate) fn output_sender(&self) -> mpsc::Sender<OutboundCallFrame> {
        self.out.clone()
    }

    /// The session's audit queue, started on first use.
    fn audit_queue(&self) -> mpsc::Sender<AuditJob> {
        self.audit_queue
            .get_or_init(|| audit_queue::start(Arc::clone(&self.store), self.out.clone()))
            .clone()
    }

    /// Where the session queues a terminal that [`OutboundCallFrame::needs_audit`]:
    /// the queue writes its row, then hands it to the output channel. The
    /// session keeps draining that channel while it waits for room.
    pub(crate) fn audited_output_sender(&self) -> mpsc::Sender<AuditJob> {
        self.audit_queue()
    }

    /// The audit queue if it was ever started; nothing to flush otherwise.
    pub(crate) fn started_audit_queue(&self) -> Option<mpsc::Sender<AuditJob>> {
        self.audit_queue.get().cloned()
    }

    /// Test stand-in for the session's routing of an audited terminal: queue
    /// it, then wait until its row is written and the frame is in the output
    /// channel, as an inline send would have left it.
    #[cfg(test)]
    pub(crate) async fn send_audited(&self, frame: OutboundCallFrame) {
        let queue = self.audit_queue();
        let _ = queue.send(AuditJob::Terminal(frame)).await;
        let (done, flushed) = tokio::sync::oneshot::channel();
        let _ = queue.send(AuditJob::Flush(done)).await;
        let _ = flushed.await;
    }

    async fn final_start(
        &self,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> Result<Option<InboundDispatchGuard>, FinalStartRefusal> {
        #[cfg(test)]
        {
            let wait = self
                .final_start_wait
                .lock()
                .expect("final start wait lock poisoned")
                .take();
            if let Some(wait) = wait {
                let _ = wait.entered.send(());
                let _ = wait.release.await;
            }
        }
        if surface == CallSurfaceKind::Management
            && name == fed_core::profile::QUANTUM_SAFE_VAULT_OPERATION
            && !self.quantum_safe
        {
            return Err(FinalStartRefusal::link_not_quantum_safe());
        }
        if surface == CallSurfaceKind::Management
            && fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&name)
        {
            let Some(authority) = self.authority.as_ref().cloned() else {
                return Ok(None);
            };
            let store = Arc::clone(&self.store);
            let peer = peer.clone();
            let module = module.to_owned();
            let name = name.to_owned();
            let snapshot = snapshot.clone();
            return crate::blocking::run_blocking("approver vault dispatch fence", move || {
                let _fence = store
                    .remote_vault_fence
                    .lock()
                    .map_err(|_| FinalStartRefusal::plain("fed_not_exposed"))?;
                match store.remote_pair_vault_hold(peer.public_key) {
                    Ok(None) => {}
                    Ok(Some(_)) => return Err(FinalStartRefusal::vault_hold()),
                    Err(_) => return Err(FinalStartRefusal::plain("fed_not_exposed")),
                }
                authority
                    .final_start_checked(&peer, surface, &module, &name, &snapshot)
                    .map(Some)
                    .map_err(FinalStartRefusal::plain)
            })
            .await
            .unwrap_or_else(|_| Err(FinalStartRefusal::plain("fed_not_exposed")));
        }
        match &self.authority {
            Some(authority) => authority
                .final_start_checked(peer, surface, module, name, snapshot)
                .map(Some)
                .map_err(FinalStartRefusal::plain),
            // The legacy constructor remains available for profile-only unit
            // tests. Runtime-created forwarders always install an authority and
            // therefore cannot take this compatibility path.
            None => Ok(None),
        }
    }

    /// The terminal for a call the final-start fence refused. A route that no
    /// longer permits the call is a definite refusal; a module or grant that
    /// is not settled yet is transient, like the same verdict at the first
    /// check.
    fn final_start_refusal(
        &self,
        refusal: FinalStartRefusal,
        module: &str,
        surface: CallSurfaceKind,
        name: &str,
        fenced_message: &'static str,
    ) -> (FinalStartRefusal, &'static str) {
        if refusal.code != FED_NOT_READY {
            let message = refusal
                .reason
                .map_or(fenced_message, FinalStartRefusalReason::message);
            (refusal, message)
        } else if self.dispatch.permits_call(module, surface, name) {
            (refusal, MODULE_NOT_READY_MESSAGE)
        } else {
            (FinalStartRefusal::plain("fed_not_exposed"), fenced_message)
        }
    }

    fn surface_requires_ledger(
        module: Option<&fed_core::catalog::LocalModule>,
        surface: CallSurfaceKind,
        name: &str,
    ) -> bool {
        let Some(module) = module else {
            return false;
        };

        match surface {
            CallSurfaceKind::Tool => module.tools.iter().any(|tool| {
                tool.name == name
                    && matches!(
                        tool.execution_mode,
                        WireExecutionMode::Mutating | WireExecutionMode::Unfenceable
                    )
            }),
            CallSurfaceKind::Management => module.management.as_ref().is_some_and(|management| {
                management
                    .operations
                    .iter()
                    .any(|operation| operation.name == name && operation.kind == WireOpKind::Mutate)
            }),
        }
    }

    #[cfg(test)]
    pub async fn on_call(&self, peer: &Peer, call: InboundCall) {
        if let Some(frame) = self.on_session_call(peer, call).await {
            self.wait_before_inline_output().await;
            self.output_attempt_order
                .lock()
                .expect("output attempt order lock poisoned")
                .push(frame.effect.seq);
            if frame.needs_audit() {
                self.send_audited(frame).await;
            } else {
                let _ = self.out.send(frame).await;
            }
        }
    }

    /// [`Forwarder::on_session_call_at`] for a call received just now.
    #[cfg(test)]
    pub(crate) async fn on_session_call(
        &self,
        peer: &Peer,
        call: InboundCall,
    ) -> Option<OutboundCallFrame> {
        self.on_session_call_at(peer, call, tokio::time::Instant::now())
            .await
    }

    /// Check ledger and pure-dedup entries before gates that may refuse new calls.
    pub(crate) async fn classify_existing_call(&self, call: &InboundCall) -> AdmissionDecision {
        let metadata = CallMeta::from(call);
        let decision = self.lookup_existing_decision(&metadata).await;
        if matches!(decision, AdmissionDecision::Admit) {
            let ledgered = self.effects_v1 && matches!(metadata.mutating, Some(true));
            self.effect_registry.classify(&metadata, ledgered)
        } else {
            decision
        }
    }

    pub(crate) async fn existing_call_frame(
        &self,
        peer: &Peer,
        call: &InboundCall,
        decision: AdmissionDecision,
    ) -> Option<OutboundCallFrame> {
        match decision {
            AdmissionDecision::Refuse { code, message } => {
                Some(self.refuse(peer, call, "", code, &message).await)
            }
            AdmissionDecision::ReplayRecorded { kind, body, binary } => Some(
                self.replay_recorded(&call.effect, call, kind, body, binary)
                    .await,
            ),
            AdmissionDecision::Admit => None,
        }
    }

    async fn lookup_existing_decision(&self, metadata: &CallMeta) -> AdmissionDecision {
        let admission = Arc::clone(&self.admission);
        let peer_fp = self.peer_fingerprint.clone();
        let metadata_for_read = metadata.clone();
        let ledgered = self.effects_v1 && matches!(metadata.mutating, Some(true));
        let decision = match ledger_completion_unit(move || {
            admission.lookup(&peer_fp, &metadata_for_read, ledgered)
        })
        .await
        {
            Ok(AdmissionDecision::Refuse {
                code: "fed_internal",
                message,
            }) => {
                tracing::error!(target:"forwarder",detail=%message,"effect classification failed");
                AdmissionDecision::Refuse {
                    code: "fed_dispatch_ambiguous",
                    message: INTERNAL_WIRE_MESSAGE.into(),
                }
            }
            Ok(decision) => decision,
            Err(error) => {
                tracing::error!(target:"forwarder",%error,"effect classification task failed");
                AdmissionDecision::Refuse {
                    code: "fed_dispatch_ambiguous",
                    message: INTERNAL_WIRE_MESSAGE.into(),
                }
            }
        };
        if !matches!(decision, AdmissionDecision::Admit) {
            return decision;
        }
        // A duplicate is answered at admission instead, which checks the
        // registry again.
        match self.effect_registry.classify(metadata, ledgered) {
            AdmissionDecision::Refuse {
                code: "fed_duplicate_effect",
                ..
            } => AdmissionDecision::Admit,
            decision => decision,
        }
    }

    /// What another copy of `call_meta`'s effect calls for, read just before
    /// the call would be refused as never run: the ledger's answer, or the
    /// registry's when a copy on any of the peer's sessions owns the effect.
    /// `None` when there is no copy and the refusal stands. The registry is
    /// watched across the ledger read, so a copy that is admitted, recorded
    /// and gone within it is found by reading the ledger again.
    async fn answer_for_other_copy(&self, call_meta: &CallMeta) -> Option<AdmissionDecision> {
        let ledgered = self.effects_v1 && matches!(call_meta.mutating, Some(true));
        let watch = self.effect_registry.watch(&call_meta.effect);
        for _ in 0..PURE_CLASSIFY_ATTEMPTS {
            let decision = self.lookup_existing_decision(call_meta).await;
            if !matches!(decision, AdmissionDecision::Admit) {
                return Some(decision);
            }
            match self.effect_registry.other_copy(call_meta, ledgered, &watch) {
                OtherCopy::Found(decision) => return Some(decision),
                OtherCopy::Changed => continue,
                OtherCopy::None => return None,
            }
        }
        Some(AdmissionDecision::Refuse {
            code: FED_DISPATCH_AMBIGUOUS,
            message: "effect ownership kept changing".into(),
        })
    }

    /// Refuse `call` with `code`, unless the code tells the calling machine
    /// the call never ran and another copy of the same effect has been
    /// admitted or recorded since this call was classified, on this session
    /// or another of the peer's. That copy's answer is given instead, so a
    /// change that did run is never reported as unsent. A ledgered caller
    /// must end its own registry entry first, or it would find itself.
    #[allow(clippy::too_many_arguments)]
    async fn refuse_unless_other_copy(
        &self,
        peer: &Peer,
        call: &InboundCall,
        call_meta: &CallMeta,
        canonical_name: &str,
        code: &str,
        message: &str,
        payload_len: Option<usize>,
        reason: Option<FinalStartRefusalReason>,
    ) -> OutboundCallFrame {
        if refusal_proves_never_ran(code) {
            if let Some(decision) = self.answer_for_other_copy(call_meta).await {
                if let Some(frame) = self.existing_call_frame(peer, call, decision).await {
                    return frame;
                }
            }
        }
        self.refuse_with_payload_len(
            peer,
            call,
            canonical_name,
            code,
            message,
            payload_len,
            reason,
        )
        .await
    }

    /// Handle one inbound `call`. Admission is decided inline; an admitted call
    /// spawns its dispatch task and returns. Immediate terminals are returned to
    /// the session so it can place them on the bounded output queue itself.
    ///
    /// `received_at` is when the session read the `call` frame. The call's
    /// `deadline_ms` budget runs from then (fed-wire §8.4: "enforced
    /// serving-side from receipt"), so the session's own work before this
    /// method, such as applying confirmed ranges, is charged to the call.
    ///
    /// The session's frame loop awaits this call before it reads its next
    /// frame, so admission always finishes first: a ledgered call's durable
    /// admission (one commit, about 1.5 ms on a Linux disk) holds only this
    /// session's loop, never an async worker, because the transaction runs on
    /// a blocking thread. Two earlier steps can hold the loop longer: claim
    /// placement for an attributed call, bounded by
    /// [`CLAIM_PLACEMENT_BUDGET`], and the final-start fence, which for the
    /// phone's vault operations waits on the store's vault lock and a store
    /// read. One consequence is that a peer's CANCEL for this
    /// call is read only after admission, and then reaches the in-flight
    /// call, never the pending admission. The cancel and session-close arms
    /// of the admission wait are kept for a caller that drives this method
    /// concurrently with [`Forwarder::on_cancel`] or [`Forwarder::shutdown`].
    /// Admission is not moved off the frame loop on purpose: the ledger
    /// refuses a sequence at or below its high-water mark, so admissions
    /// that complete out of arrival order would fence a valid call, and the
    /// session's watermark fallback relies on admission having finished.
    ///
    /// `peer` is the live profile entry for the session's authenticated key —
    /// looked up per call, never cached across profile reloads (§8.3).
    pub(crate) async fn on_session_call_at(
        &self,
        peer: &Peer,
        mut call: InboundCall,
        received_at: tokio::time::Instant,
    ) -> Option<OutboundCallFrame> {
        // Use the receipt clock also carried into read summaries, rather than
        // restarting after admission or when a spawned dispatch is scheduled.
        let mut timings = PeerDispatchTimings::from_started(received_at);
        // Refresh peer authority without adopting a replacement session's
        // generation. The final-start fence rechecks this handoff before pure
        // dispatch or ledger admission; durable admission may still await I/O.
        self.refresh_authority(&mut call);
        let call_meta = CallMeta::from(&call);
        let decision = timings
            .measure(
                PeerDispatchStage::Lookup,
                self.lookup_existing_decision(&call_meta),
            )
            .await;
        if let Some(frame) = self.existing_call_frame(peer, &call, decision).await {
            return Some(frame);
        }
        if (call.origin.is_some()
            && call.authority_snapshot.device_class != Some(crate::roster::DeviceClass::Computer))
            || crate::claims::validate_call_origin(
                call.peer_call_origin_v1,
                call.on_behalf_of.as_ref(),
                call.origin.as_ref(),
            )
            .is_err()
        {
            return Some(
                self.refuse_unless_other_copy(
                    peer,
                    &call,
                    &call_meta,
                    "",
                    "fed_bad_call",
                    "invalid call origin facts",
                    None,
                    None,
                )
                .await,
            );
        }
        if let Some(value) = &call.on_behalf_of {
            if call.authority_snapshot.device_class != Some(crate::roster::DeviceClass::Computer)
                || crate::claims::Claim::parse(value).is_err()
            {
                return Some(
                    self.refuse_unless_other_copy(
                        peer,
                        &call,
                        &call_meta,
                        "",
                        "fed_bad_call",
                        "invalid claim or non-computer claimant",
                        None,
                        None,
                    )
                    .await,
                );
            }
            call.on_behalf_of = Some(
                crate::claims::Claim::parse(value)
                    .expect("validated claim")
                    .wire(),
            );
        }
        let CheckedCall {
            surface: surface_kind,
            canonical,
            relay_target,
        } = match self.check_call(peer, &call) {
            Ok(checked) => checked,
            Err(refusal) => {
                return Some(
                    self.refuse_unless_other_copy(
                        peer,
                        &call,
                        &call_meta,
                        &refusal.name,
                        refusal.code,
                        &refusal.message,
                        refusal.payload_len,
                        None,
                    )
                    .await,
                );
            }
        };
        // Keep the original declaration for replay identity; an unpinnable
        // forwarded call still needs a durable serving record for this effect.
        // It consumes the same quota and advances the same sequence fence as
        // any other ledgered call, even if the origin declared it pure.
        let ledgered = self.effects_v1
            && (matches!(call.mutating, Some(true))
                || matches!(relay_target, Some(RelayTarget::Unpinned)));

        let mut prepared = if matches!(relay_target, Some(RelayTarget::Restarting)) {
            // Placed once its module is back.
            PreparedDispatch {
                relay_target,
                ..Default::default()
            }
        } else {
            match self
                .place_call(
                    peer,
                    &call,
                    surface_kind,
                    &canonical.name,
                    relay_target,
                    received_at,
                    &mut timings,
                )
                .await
            {
                Ok(prepared) => prepared,
                // Placement can take seconds, long enough for a copy of this
                // effect on another session to be admitted or recorded.
                Err((code, message)) => {
                    return Some(
                        self.refuse_unless_other_copy(
                            peer,
                            &call,
                            &call_meta,
                            &canonical.name,
                            code,
                            message,
                            None,
                            None,
                        )
                        .await,
                    );
                }
            }
        };

        #[cfg(test)]
        if let Some(authority) = &self.authority {
            timings
                .measure(
                    PeerDispatchStage::FinalStart,
                    authority.wait_before_final_start(),
                )
                .await;
        }
        prepared.timings = Some(timings);

        if ledgered {
            self.start_ledgered(
                peer,
                call,
                surface_kind,
                canonical,
                call_meta,
                received_at,
                prepared,
            )
            .await
        } else {
            self.start_pure(
                peer,
                call,
                surface_kind,
                canonical,
                call_meta,
                received_at,
                prepared,
            )
            .await
        }
    }

    /// The checks that refuse a call before any admission state exists: the
    /// call shape the session negotiated, the surface's body contract, and the
    /// peer's current exposure. Returns the surface and the canonical body to
    /// dispatch.
    fn check_call(
        &self,
        peer: &Peer,
        call: &InboundCall,
    ) -> Result<CheckedCall, PreAdmissionRefusal> {
        if matches!(call.mutating, Some(true)) && !self.effects_v1 {
            // fed-wire §8.8 scopes `mutating:true` to effects-v1 sessions; on
            // an older session this call shape violates the negotiated feature set.
            return Err(PreAdmissionRefusal::new(
                "",
                "fed_bad_call",
                "mutating calls require effects-v1",
            ));
        }

        let tool_surface = ToolSurface;
        let management_surface = ManagementSurface;
        let (surface_kind, surface): (CallSurfaceKind, &dyn SurfaceDispatch) = match &call.surface {
            CallSurface::Tool => (CallSurfaceKind::Tool, &tool_surface),
            CallSurface::Management => {
                if !call.peer_mgmt_v1 {
                    return Err(PreAdmissionRefusal::new(
                        "",
                        "fed_bad_call",
                        "management surface requires mgmt-v1",
                    ));
                }
                (CallSurfaceKind::Management, &management_surface)
            }
            CallSurface::Unknown(raw) => {
                return Err(PreAdmissionRefusal::new(
                    "",
                    "fed_bad_call",
                    &format!("unknown call surface '{raw}'"),
                ));
            }
        };

        // Exposure and body validation are zero-dispatch decisions and therefore
        // precede execution-slot acquisition (§8.3, §8.7).
        let canonical = if call.framed {
            // Only management operations declare payloads. Subscriptions and
            // share calls have closed headers, so a `call` is the only frame
            // that can arrive framed.
            if surface_kind != CallSurfaceKind::Management {
                return Err(PreAdmissionRefusal::new(
                    "",
                    FED_PAYLOAD_NOT_ACCEPTED,
                    "framed calls are accepted only on the management surface",
                ));
            }
            canonicalize_framed_management_body(&call.body)
                .map_err(|message| PreAdmissionRefusal::new("", "fed_bad_call", &message))?
        } else {
            surface
                .canonicalize(&call.body)
                .map_err(|message| PreAdmissionRefusal::new("", "fed_bad_call", &message))?
        };
        if matches!(
            canonical.name.as_str(),
            "federation_call_when_online" | "federation_call_status" | "federation_call_cancel"
        ) {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_exposed",
                "operation is not exposed to this peer",
            ));
        }
        let batch_offer = crate::remote_pairing_batch::offer_operation(
            &call.module,
            surface_kind,
            &canonical.name,
        );
        if batch_offer
            && (!call.authority_snapshot.effective_verified
                || !crate::remote_pairing_batch::class_admits(call.authority_snapshot.device_class))
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_authorized",
                "not an eligible remote pairing device",
            ));
        }
        if batch_offer && canonical.name != crate::remote_pairing_batch::OFFER_WATCH {
            // Validate the original params before normalization can erase duplicate keys.
            crate::remote_pairing_batch::PeerOffers::mutation_params(&canonical.name, &call.body)
                .map_err(|code| {
                PreAdmissionRefusal::new(&canonical.name, code, "invalid batch offer parameters")
            })?;
        }
        if !self
            .dispatch
            .permits_call(&call.module, surface_kind, &canonical.name)
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_exposed",
                "operation is not exposed to this peer",
            ));
        }
        // The fixed lists for approving devices and own declared operations stand
        // in for the exposure checks below only for sessions admitted above.
        // Any other caller hears exactly what an unexposed operation answers.
        let approval_call =
            crate::consent_key::is_approval_operation(&call.module, surface_kind, &canonical.name);
        if approval_call
            && (!call.authority_snapshot.effective_verified
                || !crate::consent_key::approval_class_admits(
                    call.authority_snapshot.device_class,
                    &canonical.name,
                ))
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_exposed",
                "operation is not exposed to this peer",
            ));
        }
        let own_declared_operation_call = phone_switches::is_own_declared_operation_call(
            &call.module,
            surface_kind,
            &canonical.name,
        );
        if own_declared_operation_call
            && (!call.authority_snapshot.effective_verified
                || !phone_switches::class_admits_own_call(
                    call.authority_snapshot.device_class,
                    &canonical.name,
                ))
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_exposed",
                "operation is not exposed to this peer",
            ));
        }
        if call.authority_snapshot.device_access_pending
            && call.authority_snapshot.effective_verified
            && !approval_call
            && !own_declared_operation_call
            && !batch_offer
            && !(surface_kind == CallSurfaceKind::Management
                && NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&canonical.name.as_str()))
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                FED_NOT_READY,
                "device access has not been loaded yet",
            ));
        }
        // The peer has a sharing approval for this module, but the module has
        // not registered or published its sharing declaration since this
        // daemon started. Its operations are not dispatched, and the answer is
        // transient: refusing it as unknown or not exposed would tell the peer
        // the switch was turned off. Never-federate operations keep their own
        // refusal below.
        if matches!(surface_kind, CallSurfaceKind::Management)
            && !NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&canonical.name.as_str())
            && !batch_offer
            && call.authority_snapshot.module_unavailable(&call.module)
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                FED_NOT_READY,
                MODULE_NOT_READY_MESSAGE,
            ));
        }
        let declared = call
            .authority_snapshot
            .declaration_fence(&call.module, surface_kind, &canonical.name)
            .is_some();
        let retained = self.local_catalog_rx.borrow();
        let catalog = retained
            .as_ref()
            .and_then(|retained| retained.as_ref().ok());
        let local = catalog.and_then(|catalog| {
            catalog
                .modules
                .iter()
                .find(|module| module.module_id == call.module)
        });
        let profile_exposed = || {
            surface.exposed(
                peer,
                &call.module,
                &canonical.name,
                call.authority_snapshot.effective_verified,
                &call.authority_snapshot.static_expose,
                call.authority_snapshot.org_grant_exposure.as_deref(),
            )
        };
        let restart_refusal = || {
            (call.authority_snapshot.restart_offer_refusal(
                peer,
                surface_kind,
                &call.module,
                &canonical.name,
            ) && local.is_some_and(|module| match surface_kind {
                CallSurfaceKind::Tool => {
                    module.tools.iter().any(|tool| tool.name == canonical.name)
                }
                CallSurfaceKind::Management => {
                    !module.is_watch_operation(&canonical.name)
                        && module
                            .management
                            .iter()
                            .flat_map(|surface| &surface.operations)
                            .any(|op| op.name == canonical.name)
                }
            }))
            .then(|| {
                PreAdmissionRefusal::new(&canonical.name, FED_NOT_READY, MODULE_NOT_READY_MESSAGE)
            })
        };
        if !approval_call
            && !own_declared_operation_call
            && !batch_offer
            && !declared
            && call.authority_snapshot.declaration_unread(&call.module)
            && local.is_some_and(|module| match surface_kind {
                CallSurfaceKind::Tool => {
                    module.tools.iter().any(|tool| tool.name == canonical.name)
                }
                CallSurfaceKind::Management => {
                    !NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&canonical.name.as_str())
                        && module
                            .management
                            .iter()
                            .flat_map(|surface| &surface.operations)
                            .any(|op| op.name == canonical.name)
                }
            })
            && !profile_exposed()
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                FED_NOT_READY,
                MODULE_NOT_READY_MESSAGE,
            ));
        }
        if !approval_call
            && !own_declared_operation_call
            && !batch_offer
            && !declared
            && !peer.configured_module(
                &call.module,
                &call.authority_snapshot.static_expose,
                call.authority_snapshot.org_grant_exposure.as_deref(),
            )
        {
            if let Some(refusal) = restart_refusal() {
                return Err(refusal);
            }
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_unknown_module",
                &format!("module '{}' is not exposed to this peer", call.module),
            ));
        }
        // The module handler's admission-facts path has no production callers and
        // cannot distinguish a federated caller from a local one. The forwarder
        // is the boundary that knows, so keeping this refusal here preserves the
        // local-only operation for its intended user.
        if matches!(surface_kind, CallSurfaceKind::Management)
            && NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&canonical.name.as_str())
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_exposed",
                "operation is not exposed to this peer",
            ));
        }
        if !approval_call
            && !own_declared_operation_call
            && !batch_offer
            && !declared
            && !profile_exposed()
        {
            if let Some(refusal) = restart_refusal() {
                return Err(refusal);
            }
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_exposed",
                &format!(
                    "{} '{}' on module '{}' is not exposed to this peer",
                    surface_kind.exposure_axis(),
                    canonical.name,
                    call.module
                ),
            ));
        }
        if !approval_call
            && !own_declared_operation_call
            && !batch_offer
            && !call
                .authority_snapshot
                .device_selects(surface_kind, &call.module, &canonical.name)
        {
            if let Some(refusal) = restart_refusal() {
                return Err(refusal);
            }
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_exposed",
                "operation is off or unavailable for this device",
            ));
        }

        if batch_offer
            && canonical.name != crate::remote_pairing_batch::OFFER_WATCH
            && !Self::surface_requires_ledger(local, surface_kind, &canonical.name)
        {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                FED_NOT_READY,
                MODULE_NOT_READY_MESSAGE,
            ));
        }
        let declaration_fence = (!batch_offer)
            .then(|| {
                call.authority_snapshot.declaration_only_fence(
                    peer,
                    &call.module,
                    surface_kind,
                    &canonical.name,
                )
            })
            .flatten();
        if let Some(fence) = declaration_fence {
            // Use operation properties from the same publication that supplied
            // the grant, not the old catalog while a new grant is being installed.
            if local.is_none()
                || !catalog.is_some_and(|catalog| fence.matches_catalog(catalog, &call.module))
            {
                return Err(PreAdmissionRefusal::new(
                    &canonical.name,
                    FED_NOT_READY,
                    MODULE_NOT_READY_MESSAGE,
                ));
            }
        }
        let is_watch = matches!(surface_kind, CallSurfaceKind::Management)
            && local.is_some_and(|module| module.is_watch_operation(&canonical.name));
        if is_watch
            || (batch_offer && canonical.name == crate::remote_pairing_batch::OFFER_WATCH)
            || (approval_call && canonical.name == crate::presence::WATCH)
        {
            // A watch is never a unary call, whatever this session negotiated:
            // it is held open only as a subscription (fed-wire §8.1, §8.9).
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                "fed_not_exposed",
                "watch operations are not callable; open them with subscribe",
            ));
        }

        if let Some(payload_len) = canonical.payload_len {
            // Checked after exposure, so a peer learns whether an operation
            // takes payloads only for operations it may call. Without a local
            // catalog (during startup) no declaration is known, and the call
            // is refused rather than forwarded unchecked.
            let max_bytes = local.and_then(|module| module.payload_max_bytes(&canonical.name));
            let Some(max_bytes) = max_bytes else {
                return Err(PreAdmissionRefusal::new(
                    &canonical.name,
                    FED_PAYLOAD_NOT_ACCEPTED,
                    "operation does not accept a payload",
                )
                .with_payload_len(payload_len));
            };
            if u64::try_from(payload_len).unwrap_or(u64::MAX) > max_bytes {
                return Err(PreAdmissionRefusal::new(
                    &canonical.name,
                    FED_PAYLOAD_TOO_LARGE,
                    &format!("payload exceeds the operation's {max_bytes}-byte limit"),
                )
                .with_payload_len(payload_len));
            }
        }

        let declared_pure =
            matches!(call.mutating, Some(false)) || (!self.effects_v1 && call.mutating.is_none());
        let pins = self.dispatch.supports_target_pins();
        let relay_target = if approval_call || own_declared_operation_call || batch_offer {
            None
        } else {
            let catalog = catalog.filter(|_| pins);
            let restarting = catalog.is_some_and(|catalog| catalog.is_restarting(&call.module));
            Some(
                match catalog.and_then(|catalog| catalog.target_pin(&call.module)) {
                    Some(pin) => RelayTarget::Pinned(pin),
                    None if restarting && declared_pure => RelayTarget::Restarting,
                    None => RelayTarget::Unpinned,
                },
            )
        };
        // When the target can be pinned, keep the caller's mutation declaration
        // even against a now-pure surface. A pure declaration against a
        // ledgered surface lacks durable caller intent and must not execute on
        // the pure path.
        let requires_ledger = if approval_call {
            crate::consent_key::approval_operation_is_mutating(&canonical.name)
        } else {
            !own_declared_operation_call
                && Self::surface_requires_ledger(local, surface_kind, &canonical.name)
        };
        // The check above can only clear a pure declaration against a local
        // catalog that names the module. Without one, the operation may be a
        // mutation, and running it on the pure path would leave no durable
        // record on either side, so it is refused before any dispatch. The
        // fixed lists answer mutability without the catalog, and a batch offer
        // already demanded a ledgered surface above.
        if declared_pure && !approval_call && !own_declared_operation_call && !batch_offer {
            if catalog.is_none() {
                return Err(PreAdmissionRefusal::new(
                    &canonical.name,
                    FED_NOT_READY,
                    "the local module catalog has not been read yet",
                ));
            }
            if local.is_none() {
                return Err(PreAdmissionRefusal::new(
                    &canonical.name,
                    FED_TARGET_UNAVAILABLE,
                    TARGET_UNAVAILABLE_MESSAGE,
                ));
            }
        }
        let unpinned = matches!(relay_target, Some(RelayTarget::Unpinned));
        // A legacy session has no durable mutation path. Refuse rather than
        // risk retrying an unpinned call against a different kind of operation.
        if unpinned && !self.effects_v1 {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                FED_TARGET_UNAVAILABLE,
                "target module cannot be pinned on this session",
            ));
        }
        // A daemon without pins can't prove that the module this catalog lists
        // is the one that gets the call, so there the serving ledger records
        // the call instead of refusing it.
        if declared_pure && requires_ledger && (pins || !unpinned) {
            return Err(PreAdmissionRefusal::new(
                &canonical.name,
                FED_MUTABILITY_STALE,
                "caller mutability declaration is stale for the current local surface",
            ));
        }

        Ok(CheckedCall {
            surface: surface_kind,
            canonical,
            relay_target,
        })
    }

    /// Admit a ledgered call durably, then start its dispatch. Returns the
    /// terminal to send at once, or `None` once the dispatch task owns the
    /// call.
    #[allow(clippy::too_many_arguments)]
    async fn start_ledgered(
        &self,
        peer: &Peer,
        call: InboundCall,
        surface_kind: CallSurfaceKind,
        canonical: CanonicalCall,
        call_meta: CallMeta,
        received_at: tokio::time::Instant,
        mut prepared: PreparedDispatch,
    ) -> Option<OutboundCallFrame> {
        let mut timings = prepared
            .timings
            .take()
            .unwrap_or_else(|| PeerDispatchTimings::from_started(received_at));
        let effect = call.effect.clone();
        let elapsed_ms = u64::try_from(received_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms >= call.deadline_ms {
            return Some(
                self.refuse(
                    peer,
                    &call,
                    &canonical.name,
                    "fed_deadline",
                    "deadline exceeded",
                )
                .await,
            );
        }

        let cancel = CancellationToken::new();
        // docs/fed-wire.md §8.8 requires rejecting an incoming ledgered call
        // whose effect key is pure-owned, before SQLite or dispatch. A
        // ledgered-owned key, on this session or another of the peer's, is
        // not rejected here because SQLite must classify it as a replay,
        // fence, or expiry instead of a cross-class duplicate.
        let hold = match self.effect_registry.begin_ledgered(
            &effect,
            self.session_owner,
            cancel.clone(),
            call_meta.on_behalf_of.clone(),
        ) {
            Ok(hold) => Arc::new(hold),
            Err(refusal) => {
                let (code, message) = match refusal {
                    AdmissionDecision::Refuse { code, message } => (code, message),
                    _ => ("fed_dispatch_ambiguous", INTERNAL_WIRE_MESSAGE.to_string()),
                };
                return Some(
                    self.refuse(peer, &call, &canonical.name, code, &message)
                        .await,
                );
            }
        };
        let precommit = PrecommitState::new();
        let mut owner_guard = PendingOwnerGuard {
            hold: Some(Arc::clone(&hold)),
            admission: Arc::clone(&self.admission),
            peer_fp: self.peer_fingerprint.clone(),
            effect: effect.clone(),
            precommit: Arc::clone(&precommit),
            transferred: false,
            released_unrun: None,
        };
        let released_call = ReleasedCall {
            call: call_meta.clone(),
            module: call.module.clone(),
            tool: canonical.name.clone(),
            started: received_at,
        };

        let ledger_final_start_guard = match timings
            .measure(
                PeerDispatchStage::FinalStart,
                self.final_start(
                    peer,
                    surface_kind,
                    &call.module,
                    &canonical.name,
                    &call.authority_snapshot,
                ),
            )
            .await
        {
            Ok(guard) => guard,
            Err(refusal) => {
                let (refusal, message) = self.final_start_refusal(
                    refusal,
                    &call.module,
                    surface_kind,
                    &canonical.name,
                    "authority changed before ledger admission",
                );
                // Nothing was admitted for this call. End its registry entry
                // so the check for another copy does not find this one.
                hold.end();
                return Some(
                    self.refuse_unless_other_copy(
                        peer,
                        &call,
                        &call_meta,
                        &canonical.name,
                        refusal.code,
                        message,
                        None,
                        refusal.reason,
                    )
                    .await,
                );
            }
        };
        // The fence above can wait on the vault lock and a store read, so
        // the deadline may have passed since it was last checked. Refusing
        // now writes no admitted row, so reconciliation can still prove the
        // call never ran; admitting first would leave an abandoned row that
        // reads as outcome-unknown. The wait below starts from this fresh
        // reading too.
        let elapsed_ms = u64::try_from(received_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms >= call.deadline_ms {
            return Some(
                self.refuse(
                    peer,
                    &call,
                    &canonical.name,
                    "fed_deadline",
                    "deadline exceeded",
                )
                .await,
            );
        }
        let admission = Arc::clone(&self.admission);
        let peer_fingerprint = self.peer_fingerprint.clone();
        let admission_call = call_meta.clone();
        let late_effect = effect.clone();
        let execution_budget = Arc::clone(&self.execution_budget);
        let drain = Arc::clone(&self.drain);
        let blocking_precommit = Arc::clone(&precommit);
        let reservation_bytes = self.peer_max_body_bytes;
        let blocking_released = released_call.clone();
        // Ends the registry entry no earlier than the transaction: a row this
        // thread commits after its call gave up is recorded as never
        // dispatched before another copy can find the effect free.
        let blocking_hold = Arc::clone(&hold);
        let passes_drain = answers_presence(&call.module, surface_kind, &canonical.name);
        #[cfg(test)]
        let hooks = Arc::clone(&self.store);
        // From here until promotion, a release means the call never reached
        // its dispatch task: a committed row it leaves is recorded as never
        // dispatched, here or by the admission thread below.
        owner_guard.released_unrun = Some(released_call);
        let mut admission_task = crate::blocking::start_blocking("ledger admission", move || {
            let _hold = blocking_hold;
            let mut failure_guard = PrecommitFailureGuard::new(Arc::clone(&blocking_precommit));
            #[cfg(test)]
            hooks.fault_hooks().check(FaultPoint::BeforeLedgerAdmission);
            // After the daemon's drain notice no new call may start, so
            // no execution slot is granted. The check sits in the slot
            // step, not before the ledger transaction, because the ledger
            // must still see an effect it already knows: a re-send of a
            // recorded effect gets its recorded terminal, and a re-send of
            // an admitted one gets `fed_seq_fenced` ("may have run";
            // docs/fed-wire.md §8.7 steps 1-3). Refusing those with
            // `fed_busy` instead would tell the calling machine that a
            // mutation which did run was never sent.
            //
            // A refused slot makes the ledger answer `fed_busy` and write
            // no row, so nothing was dispatched: the same answer the
            // session-rotation drain gives a new call (docs/fed-wire.md
            // §3.5, §8.7 step 5). The calling machine's classifier
            // (`ledgered_terminal_disposition` in runtime.rs) settles
            // `fed_busy` as `not_sent`, proof that the call never ran.
            //
            // The gauge unit is taken before the latch is read. Both are
            // sequentially consistent, so a drain that sets the latch
            // after this read is certain to see the unit when it reads
            // the gauge, and a drain that set it before is refused here.
            let mut acquire = || {
                let ledgered = (!passes_drain).then(|| drain.hold_ledgered());
                if ledgered.is_some() && drain.is_draining() {
                    return false;
                }
                execution_budget.try_acquire().is_some_and(|permit| {
                    blocking_precommit.acquire(AdmissionSlot { permit, ledgered })
                })
            };
            let result = admission.admit_ledgered(
                &peer_fingerprint,
                &admission_call,
                reservation_bytes,
                &mut acquire,
            );
            match &result {
                Ok(result) if result.committed => {
                    let released = match blocking_precommit.commit() {
                        Ok(PrecommitCommit::Owned) => None,
                        Ok(PrecommitCommit::Released(ledgered)) => Some(ledgered),
                        Err(reason) => {
                            tracing::error!(target: "forwarder", effect_id = %late_effect,
                                detail = %reason,
                                "could not activate the admission of a call after it was committed");
                            return Ok(TypedAdmissionResult {
                                decision: AdmissionDecision::Refuse {
                                    code: "fed_dispatch_ambiguous",
                                    message: INTERNAL_WIRE_MESSAGE.into(),
                                },
                                committed: true,
                            });
                        }
                    };
                    failure_guard.committed();
                    if !matches!(result.decision, AdmissionDecision::Admit) {
                        log_refused_abandon(
                            admission.abandon_admitted(&peer_fingerprint, &late_effect),
                            &late_effect,
                        );
                        return Err(
                            "admission transaction committed a non-Admit decision".to_string()
                        );
                    }
                    if let Some(_ledgered) = released {
                        // The call was released (deadline, cancel, session
                        // close or a dropped owner) before this commit, so
                        // nothing will ever promote the row to a dispatch.
                        // The drain unit kept at release is held until the
                        // proof is written.
                        blocking_released
                            .record_not_dispatched(admission.as_ref(), &peer_fingerprint);
                    }
                }
                Ok(result) if matches!(result.decision, AdmissionDecision::Admit) => {
                    return Err(
                        "admission transaction returned Admit without committing".to_string()
                    );
                }
                Ok(_) | Err(_) => {}
            }
            result
        });

        let remaining = Duration::from_millis(call.deadline_ms.saturating_sub(elapsed_ms));
        enum PrecommitTransition {
            Completed(Result<TypedAdmissionResult, String>),
            Released(&'static str, &'static str),
        }
        // Leaving through a release arm drops the join handle, which
        // detaches the blocking transaction without stopping it. It then
        // finds its owner gone: `precommit` and the pending-owner guard
        // release or abandon whatever it committed.
        let transition = timings
            .measure(PeerDispatchStage::Admission, async {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep(remaining) => {
                        PrecommitTransition::Released("fed_deadline", "deadline exceeded")
                    }
                    () = cancel.cancelled() => {
                        PrecommitTransition::Released("fed_cancelled", "cancelled")
                    }
                    () = self.shutdown.cancelled() => {
                        PrecommitTransition::Released("fed_session_closed", SESSION_ENDED_MESSAGE)
                    }
                    joined = &mut admission_task => {
                        PrecommitTransition::Completed(joined.unwrap_or_else(|error| {
                            Err(format!("admission task failed: {error}"))
                        }))
                    }
                }
            })
            .await;

        let typed = match transition {
            PrecommitTransition::Completed(Ok(result)) => result,
            PrecommitTransition::Completed(Err(message)) => {
                // An internal failure proves nothing about the row it may
                // have left: keep it outcome-unknown.
                owner_guard.released_unrun = None;
                tracing::error!(target: "forwarder", effect_id = %effect, error = %message,
                    "the transaction that admits a call failed");
                return Some(
                    self.refuse(
                        peer,
                        &call,
                        &canonical.name,
                        "fed_internal",
                        INTERNAL_WIRE_MESSAGE,
                    )
                    .await,
                );
            }
            PrecommitTransition::Released(code, message) => {
                return Some(
                    self.refuse(peer, &call, &canonical.name, code, message)
                        .await,
                );
            }
        };
        match typed.decision {
            AdmissionDecision::Refuse { code, message } => {
                if code == "fed_internal" {
                    tracing::error!(target: "forwarder", effect_id = %effect, error = %message,
                        "an internal error refused a call");
                    return Some(
                        self.refuse(peer, &call, &canonical.name, code, INTERNAL_WIRE_MESSAGE)
                            .await,
                    );
                }
                // The ledger reports every refused slot as `max_in_flight
                // reached`; once the latch is set, the drain is the reason.
                let message = if code == "fed_busy" && !passes_drain && self.drain.is_draining() {
                    DRAINING_MESSAGE
                } else {
                    message.as_str()
                };
                return Some(
                    self.refuse(peer, &call, &canonical.name, code, message)
                        .await,
                );
            }
            AdmissionDecision::ReplayRecorded { kind, body, binary } => {
                return Some(
                    self.replay_recorded(&effect, &call, kind, body, binary)
                        .await,
                );
            }
            AdmissionDecision::Admit => {}
        }
        // The admitted row now exists. The drain gauge has counted it since
        // the transaction took its slot; the unit sits in `precommit` until
        // the promotion below hands it to the dispatch task, and every
        // early return before that releases it with the slot.

        #[cfg(any(test, feature = "fault-hooks"))]
        self.store
            .fault_hooks()
            .check(FaultPoint::AfterAdmittedFsyncBeforeDispatch);

        let elapsed_ms = u64::try_from(received_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let release = if elapsed_ms >= call.deadline_ms {
            Some(("fed_deadline", "deadline exceeded"))
        } else if cancel.is_cancelled() {
            Some(("fed_cancelled", "cancelled"))
        } else if self.shutdown.is_cancelled() {
            Some(("fed_session_closed", SESSION_ENDED_MESSAGE))
        } else {
            None
        };
        if let Some((code, message)) = release {
            return Some(
                self.refuse(peer, &call, &canonical.name, code, message)
                    .await,
            );
        }

        let (slot, occupied) = match self
            .effect_registry
            .promote_ledgered(&hold, || precommit.transfer())
        {
            Promotion::Promoted(slot) => (Some(slot), false),
            Promotion::Occupied => (None, true),
            Promotion::NotPromoted => (None, false),
        };
        let Some(AdmissionSlot { permit, ledgered }) = slot else {
            // Promotion failed on an internal inconsistency, not a release:
            // the row stays outcome-unknown.
            owner_guard.released_unrun = None;
            if occupied {
                tracing::error!(target: "forwarder", effect_id = %effect,
                    "a committed call is already in flight under another owner");
            } else {
                tracing::error!(target: "forwarder", effect_id = %effect,
                    "could not activate a committed call for its waiting owner");
            }
            return Some(
                self.refuse(
                    peer,
                    &call,
                    &canonical.name,
                    "fed_dispatch_ambiguous",
                    INTERNAL_WIRE_MESSAGE,
                )
                .await,
            );
        };
        owner_guard.transferred();
        let running = self
            .drain
            .running_dispatches()
            .begin(&self.peer_fingerprint, &effect);
        // The gauge unit now belongs to the dispatch task, which releases it
        // once the outcome is recorded or the row abandoned.
        let admitted_at = tokio::time::Instant::now();
        prepared.timings = Some(timings);
        let mut task = self.dispatch_task(
            &call,
            surface_kind,
            canonical,
            cancel,
            received_at,
            ledger_final_start_guard,
            prepared,
        );
        task.registry_hold = Some(hold);
        tokio::spawn(Self::run_ledgered(
            task,
            permit,
            ledgered,
            running,
            admitted_at,
            self.ledger_dispatch_max,
        ));
        None
    }

    /// Admit a pure call against the peer's in-memory dedup authority, then
    /// start its dispatch. Returns the terminal to send at once, or `None`
    /// once the dispatch task owns the call.
    #[allow(clippy::too_many_arguments)]
    async fn start_pure(
        &self,
        peer: &Peer,
        call: InboundCall,
        surface_kind: CallSurfaceKind,
        canonical: CanonicalCall,
        call_meta: CallMeta,
        received_at: tokio::time::Instant,
        mut prepared: PreparedDispatch,
    ) -> Option<OutboundCallFrame> {
        let mut timings = prepared
            .timings
            .take()
            .unwrap_or_else(|| PeerDispatchTimings::from_started(received_at));
        let effect = call.effect.clone();
        // Counts every change of this effect's owners from before the ledger
        // read below until the reservation, on any of the peer's sessions.
        // A copy elsewhere can be admitted, run, record its row and leave
        // the registry entirely in that window; the reservation then finds
        // the change and the ledger is read again, so the recorded row is
        // seen instead of a stale miss.
        let watch = self.effect_registry.watch(&effect);
        let mut attempts = 0;
        let (cancel, permit, reservation) = loop {
            attempts += 1;
            // Pure admission can read the serving ledger (effects sessions use
            // `LedgerAdmission`), which is store I/O, so it runs on a blocking
            // thread rather than on this async worker. Nothing is held across
            // the await: the registry lock is taken only below.
            let policy_decision = {
                let admission = Arc::clone(&self.admission);
                let peer_fingerprint = self.peer_fingerprint.clone();
                let admission_call = call_meta.clone();
                match timings
                    .measure(
                        PeerDispatchStage::Admission,
                        ledger_completion_unit(move || {
                            admission.admit(&peer_fingerprint, &admission_call)
                        }),
                    )
                    .await
                {
                    Ok(decision) => decision,
                    Err(error) => AdmissionDecision::Refuse {
                        code: "fed_internal",
                        message: format!("pure admission task failed: {error}"),
                    },
                }
            };
            let pure_admission = timings.measure_sync(PeerDispatchStage::Permit, || 'admission: {
                match policy_decision {
                    AdmissionDecision::Admit => {}
                    decision => break 'admission Err(decision),
                }
                let elapsed_ms =
                    u64::try_from(received_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                if elapsed_ms >= call.deadline_ms {
                    break 'admission Err(AdmissionDecision::Refuse {
                        code: "fed_deadline",
                        message: "deadline exceeded".to_string(),
                    });
                }
                // Check the effect's current owners before the drain and slot
                // checks, so a copy that collides with another is answered as
                // a duplicate rather than as busy. A ledgered copy can have
                // registered while the classification above ran, and only a
                // check made now sees it; the reservation repeats it under
                // the same lock that reserves.
                if let refusal @ AdmissionDecision::Refuse { .. } =
                    self.effect_registry.classify(&call_meta, false)
                {
                    break 'admission Err(refusal);
                }
                // After the drain notice a pure call gets no execution slot
                // either. It is answered `fed_busy` before any dispatch, the
                // refusal the calling machine reads as "never ran", at the
                // same step as the ledgered refusal above.
                if self.drain.is_draining()
                    && !answers_presence(&call.module, surface_kind, &canonical.name)
                {
                    break 'admission Err(AdmissionDecision::Refuse {
                        code: "fed_busy",
                        message: DRAINING_MESSAGE.to_string(),
                    });
                }
                let Some(permit) = self.execution_budget.try_acquire() else {
                    break 'admission Err(AdmissionDecision::Refuse {
                        code: "fed_busy",
                        message: "max_in_flight reached".to_string(),
                    });
                };
                let cancel = CancellationToken::new();
                match self.effect_registry.reserve_watched(
                    &effect,
                    self.session_owner,
                    cancel.clone(),
                    call_meta.on_behalf_of.clone(),
                    Some(&watch),
                ) {
                    Ok(reservation) => Ok(Some((
                        cancel,
                        permit,
                        PureReservationGuard::new(Arc::clone(&self.effect_registry), reservation),
                    ))),
                    Err(ReserveError::Refused(refusal)) => Err(refusal),
                    Err(ReserveError::OwnershipChanged) => Ok(None),
                }
            });
            match pure_admission {
                Ok(Some(admitted)) => break admitted,
                Ok(None) if attempts < PURE_CLASSIFY_ATTEMPTS => continue,
                // The effect kept changing hands between each ledger read and
                // the reservation. Neither running the call nor saying it
                // never ran is safe without a stable read.
                Ok(None) => {
                    return Some(
                        self.refuse(
                            peer,
                            &call,
                            &canonical.name,
                            FED_DISPATCH_AMBIGUOUS,
                            "effect ownership kept changing",
                        )
                        .await,
                    )
                }
                Err(AdmissionDecision::Refuse { code, message }) => {
                    if code == "fed_internal" {
                        tracing::error!(target: "forwarder", effect_id = %effect, error = %message,
                            "an internal error refused a call");
                        return Some(
                            self.refuse(peer, &call, &canonical.name, code, INTERNAL_WIRE_MESSAGE)
                                .await,
                        );
                    }
                    return Some(
                        self.refuse(peer, &call, &canonical.name, code, &message)
                            .await,
                    );
                }
                Err(AdmissionDecision::ReplayRecorded { kind, body, binary }) => {
                    return Some(
                        self.replay_recorded(&effect, &call, kind, body, binary)
                            .await,
                    );
                }
                Err(AdmissionDecision::Admit) => unreachable!(),
            }
        };
        drop(watch);

        let elapsed_ms = u64::try_from(received_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let release = if elapsed_ms >= call.deadline_ms {
            Some(("fed_deadline", "deadline exceeded"))
        } else if cancel.is_cancelled() {
            Some(("fed_cancelled", "cancelled"))
        } else if self.shutdown.is_cancelled() {
            Some(("fed_session_closed", SESSION_ENDED_MESSAGE))
        } else {
            None
        };
        if let Some((code, message)) = release {
            reservation.release();
            drop(permit);
            return Some(
                self.refuse(peer, &call, &canonical.name, code, message)
                    .await,
            );
        }
        let final_start_guard = match timings
            .measure(
                PeerDispatchStage::FinalStart,
                self.final_start(
                    peer,
                    surface_kind,
                    &call.module,
                    &canonical.name,
                    &call.authority_snapshot,
                ),
            )
            .await
        {
            Ok(guard) => guard,
            Err(refusal) => {
                reservation.release();
                drop(permit);
                let (refusal, message) = self.final_start_refusal(
                    refusal,
                    &call.module,
                    surface_kind,
                    &canonical.name,
                    "authority changed before dispatch",
                );
                return Some(
                    self.refuse_unless_other_copy(
                        peer,
                        &call,
                        &call_meta,
                        &canonical.name,
                        refusal.code,
                        message,
                        None,
                        refusal.reason,
                    )
                    .await,
                );
            }
        };
        // The fence above can wait on the vault lock and a store read, so the
        // deadline may have passed since it was last checked. Refuse now,
        // before the call is handed to the module, rather than start it only
        // to cancel it at once.
        if received_at.elapsed() >= Duration::from_millis(call.deadline_ms) {
            reservation.release();
            drop(permit);
            return Some(
                self.refuse(
                    peer,
                    &call,
                    &canonical.name,
                    "fed_deadline",
                    "deadline exceeded",
                )
                .await,
            );
        }

        prepared.timings = Some(timings);
        let waits = matches!(prepared.relay_target, Some(RelayTarget::Restarting));
        let mut task = self.dispatch_task(
            &call,
            surface_kind,
            canonical,
            cancel,
            received_at,
            final_start_guard,
            prepared,
        );
        if waits {
            // The read uses no scope until it is placed, so it must not hold
            // up a scope rename for the length of a restart.
            if let Some(guard) = task.final_start_guard.as_mut() {
                guard.release_scope();
            }
            task.restart_wait = Some(RestartWait::new(self, peer, call, received_at));
        }
        tokio::spawn(Self::run_pure(task, permit, reservation));
        None
    }

    /// Gather what an admitted call's dispatch task takes from this session.
    #[allow(clippy::too_many_arguments)]
    fn dispatch_task(
        &self,
        call: &InboundCall,
        surface_kind: CallSurfaceKind,
        canonical: CanonicalCall,
        cancel: CancellationToken,
        received_at: tokio::time::Instant,
        final_start_guard: Option<InboundDispatchGuard>,
        prepared: PreparedDispatch,
    ) -> DispatchTask<D> {
        let elapsed_ms = u64::try_from(received_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        DispatchTask {
            prepared,
            dispatch: Arc::clone(&self.dispatch),
            admission: Arc::clone(&self.admission),
            registry_hold: None,
            out: self.out.clone(),
            audit_queue: self.audit_queue(),
            #[cfg(test)]
            output_attempt_order: Arc::clone(&self.output_attempt_order),
            shutdown: self.shutdown.clone(),
            drain: Arc::clone(&self.drain),
            store: Arc::clone(&self.store),
            peer_fingerprint: self.peer_fingerprint.clone(),
            effect: call.effect.clone(),
            module: call.module.clone(),
            call_name: canonical.name,
            call_meta: CallMeta::from(call),
            surface_kind,
            payload_len: canonical.payload_len,
            body: canonical.bytes,
            cancel,
            deadline: Duration::from_millis(call.deadline_ms.saturating_sub(elapsed_ms)),
            started: received_at,
            peer_max_body_bytes: self.peer_max_body_bytes,
            final_start_guard,
            restart_wait: None,
        }
    }

    /// Run an admitted pure call to its one terminal: the module's answer, or
    /// the deadline, a cancel or the session closing, whichever comes first.
    async fn run_pure(
        task: DispatchTask<D>,
        execution_permit: ExecutionPermit,
        reservation: PureReservationGuard,
    ) {
        let DispatchTask {
            dispatch,
            prepared,
            out,
            audit_queue,
            #[cfg(test)]
            output_attempt_order,
            shutdown,
            drain,
            store,
            peer_fingerprint,
            effect,
            module,
            call_name,
            surface_kind,
            body,
            payload_len,
            cancel,
            deadline,
            started,
            peer_max_body_bytes,
            final_start_guard,
            restart_wait,
            ..
        } = task;
        let mut execution_permit = Some(execution_permit);
        // Isolate dispatch so a panic becomes an unknown outcome rather
        // than killing the task that audits and replies to the peer.
        let dispatch_body = body;
        let mut dispatch_task: tokio::task::JoinHandle<
            Result<DispatchOutcome, Box<OutboundCallFrame>>,
        > = tokio::spawn({
            let dispatch = Arc::clone(&dispatch);
            let effect = effect.clone();
            let module = module.clone();
            let call_name = call_name.clone();
            async move {
                let (body, prepared, _guard) = match restart_wait {
                    None => (dispatch_body, prepared, None),
                    Some(wait) => {
                        drop(dispatch_body);
                        let timings = prepared
                            .timings
                            .unwrap_or_else(|| PeerDispatchTimings::from_started(started));
                        let ResumedRead {
                            canonical,
                            prepared,
                            _guard,
                        } = wait.resume(timings).await?;
                        (canonical.bytes, prepared, _guard)
                    }
                };
                Ok(dispatch
                    .call_prepared(
                        &effect,
                        &module,
                        &call_name,
                        surface_kind,
                        body,
                        payload_len.is_some(),
                        prepared,
                    )
                    .await)
            }
        });
        let outcome = tokio::select! {
            joined = &mut dispatch_task => match joined {
                Ok(Ok(outcome)) => TerminalChoice::Dispatched(outcome),
                Ok(Err(refusal)) => {
                    // Refused after waiting out a restart, before anything was
                    // sent: the same answer and audit row as at admission.
                    reservation.release();
                    drop(execution_permit.take());
                    let refusal = refusal.with_wire_handoff(final_start_guard);
                    let _ = audit_queue.send(AuditJob::Terminal(refusal)).await;
                    return;
                }
                Err(error) => TerminalChoice::Dispatched(joined_dispatch_outcome(Err(error))),
            },
            () = tokio::time::sleep(deadline) => TerminalChoice::Deadline,
            () = cancel.cancelled() => TerminalChoice::Cancelled,
            () = shutdown.cancelled() => TerminalChoice::Shutdown,
        };
        if !matches!(outcome, TerminalChoice::Dispatched(_)) {
            // A deadline, cancellation, or session close can answer a pure
            // call before dispatch finishes. The loopback CANCEL goes first,
            // while the call is still pending: once its future is dropped
            // the consumer has nothing left to cancel (fed-wire.md §8.4).
            // Then abort and join the spawned task before releasing its
            // execution slot so the slot is not counted free while the
            // dispatch task is still running.
            dispatch.cancel(&effect).await;
            dispatch_task.abort();
            let _ = (&mut dispatch_task).await;
        }

        let dispatch_frame = match outcome {
            TerminalChoice::Dispatched(outcome) => {
                drop(execution_permit.take());
                dispatch_outcome_to_frame(&effect, &module, outcome, false)
            }
            TerminalChoice::Deadline => {
                drop(execution_permit.take());
                let (frame, outcome_code) =
                    control_terminal(&effect, "fed_deadline", "deadline exceeded");
                DispatchFrame::Terminal {
                    frame,
                    outcome_code,
                    detail: None,
                }
            }
            TerminalChoice::Cancelled => {
                drop(execution_permit.take());
                let (frame, outcome_code) = control_terminal(&effect, "fed_cancelled", "cancelled");
                DispatchFrame::Terminal {
                    frame,
                    outcome_code,
                    detail: None,
                }
            }
            TerminalChoice::Shutdown => {
                drop(execution_permit.take());
                let (frame, outcome_code) =
                    control_terminal(&effect, "fed_session_closed", SESSION_ENDED_MESSAGE);
                DispatchFrame::Terminal {
                    frame,
                    outcome_code,
                    detail: None,
                }
            }
            TerminalChoice::BoundExpired => {
                unreachable!("non-ledgered calls do not watch the bound")
            }
        };
        let (frame, outcome_code, detail, should_settle) = match dispatch_frame {
            DispatchFrame::NotDispatched { .. } => unreachable!("pure calls have no proof row"),
            DispatchFrame::Terminal {
                frame,
                outcome_code,
                detail,
            } => {
                let (frame, outcome_code) =
                    cap_compliant_terminal(frame, outcome_code, peer_max_body_bytes);
                let detail = audit_module_error_detail(outcome_code, detail);
                (frame, outcome_code, detail, true)
            }
            DispatchFrame::Ambiguous => {
                let (frame, outcome_code) = control_terminal(
                    &effect,
                    FED_DISPATCH_AMBIGUOUS,
                    "local dispatch outcome is unknown",
                );
                (frame, outcome_code, None, false)
            }
        };

        if should_settle {
            #[cfg(any(test, feature = "fault-hooks"))]
            store
                .fault_hooks()
                .check(FaultPoint::AfterTerminalBeforeSettle);
            // The peer-wide tracker performs the in-flight-to-settled
            // handoff under one lock, so no session can observe a gap.
            reservation.settle();
        } else {
            reservation.release();
        }

        let audit_event = AuditEvent {
            ts_unix_ms: now_unix_ms(),
            peer_fingerprint,
            incarnation: effect.incarnation.clone(),
            seq: effect.seq,
            module,
            tool: call_name,
            decision: "allowed".to_string(),
            outcome: Some(outcome_code.to_string()),
            duration_ms: Some(started.elapsed().as_millis() as u64),
            detail: payload_audit_detail(payload_len, detail),
        };
        // Uploads and presence answers are not reads. Keep their individual
        // audit rows even on success, without folding them into read summaries.
        let summarize = payload_len.is_none()
            && !(audit_event.module == crate::consent_key::MODULE
                && audit_event.tool == crate::presence::ANSWER);
        let own_row = !summarize || audit_event.outcome.as_deref() != Some("response");
        if summarize {
            if own_row {
                store.record_pure_summary(audit_event.clone()).await;
            } else {
                store.audit_pure(audit_event.clone()).await;
            }
        }
        // A read admitted before drain may finish after the drain barrier.
        // Flush its partial bucket too rather than waiting for another minute.
        if drain.is_draining() || shutdown.is_cancelled() {
            store.flush_read_summaries().await;
        }
        #[cfg(test)]
        output_attempt_order
            .lock()
            .expect("output attempt order lock poisoned")
            .push(effect.seq);
        let frame = frame.with_wire_handoff(final_start_guard);
        if own_row {
            let _ = audit_queue
                .send(AuditJob::Terminal(frame.with_pending_audit(audit_event)))
                .await;
        } else {
            let _ = out.send(frame).await;
        }
    }

    /// Run an admitted ledgered call. Its outcome is recorded in the ledger
    /// whenever the module answers within the dispatch bound, even after a
    /// deadline, cancel or session close already ended the call on the wire.
    async fn run_ledgered(
        task: DispatchTask<D>,
        execution_permit: ExecutionPermit,
        ledgered_hold: Option<LedgeredInFlight>,
        running: RunningDispatch,
        admitted_at: tokio::time::Instant,
        ledger_dispatch_max: Duration,
    ) {
        let DispatchTask {
            dispatch,
            prepared,
            admission,
            registry_hold,
            out,
            shutdown,
            store,
            peer_fingerprint,
            effect,
            module,
            call_name,
            call_meta,
            surface_kind,
            body,
            payload_len,
            cancel,
            deadline,
            started,
            peer_max_body_bytes,
            final_start_guard,
            ..
        } = task;
        // Released when this task ends, which is after every arm below has
        // recorded or abandoned the ledger row and queued its terminal.
        let _ledgered_hold = ledgered_hold;
        let mut wire_handoff = final_start_guard;
        let mut execution_permit = Some(execution_permit);
        let dispatch_body = body;
        let mut dispatch_task = tokio::spawn({
            let dispatch = Arc::clone(&dispatch);
            let effect = effect.clone();
            let module = module.clone();
            let call_name = call_name.clone();
            async move {
                dispatch
                    .call_prepared(
                        &effect,
                        &module,
                        &call_name,
                        surface_kind,
                        dispatch_body,
                        payload_len.is_some(),
                        prepared,
                    )
                    .await
            }
        });

        let dispatch_bound = admitted_at + ledger_dispatch_max;
        let deadline_sleep = tokio::time::sleep(deadline);
        tokio::pin!(deadline_sleep);
        let bound_sleep = tokio::time::sleep_until(dispatch_bound);
        tokio::pin!(bound_sleep);

        let outcome = tokio::select! {
            outcome = &mut dispatch_task => TerminalChoice::Dispatched(joined_dispatch_outcome(outcome)),
            () = &mut deadline_sleep => TerminalChoice::Deadline,
            () = cancel.cancelled() => TerminalChoice::Cancelled,
            () = shutdown.cancelled() => TerminalChoice::Shutdown,
            () = &mut bound_sleep => TerminalChoice::BoundExpired,
        };

        match outcome {
            TerminalChoice::Dispatched(outcome) => {
                drop(execution_permit.take());
                // Audit fsyncs and ledger settlement block the calling thread. Keep the
                // allowed audit, owner removal, settle/abandon, and settled audit in one
                // blocking unit so cancellation cannot split a durable write from its
                // paired in-memory authority step; only the fault hook and send stay async.
                let settlement_store = Arc::clone(&store);
                let settlement_admission = Arc::clone(&admission);
                let settlement_hold = registry_hold.clone();
                let settlement_effect = effect.clone();
                let settlement_peer_fingerprint = peer_fingerprint.clone();
                let settlement_module = module.clone();
                let settlement_call_name = call_name.clone();
                let settlement_call_meta = call_meta.clone();
                let settlement = ledger_completion_unit(move || {
                    // Dropped on every way out of this unit, once the ledger
                    // holds what this dispatch will ever record.
                    let _running = running;
                    let audit = LedgeredAudit {
                        store: &settlement_store,
                        peer_fingerprint: &settlement_peer_fingerprint,
                        effect: &settlement_effect,
                        module: &settlement_module,
                        tool: &settlement_call_name,
                        payload_len,
                    };
                    let dispatch_frame = dispatch_outcome_to_frame(
                        &settlement_effect,
                        &settlement_module,
                        outcome,
                        true,
                    );
                    let (frame, outcome_code, detail, should_settle, not_dispatched) =
                        match dispatch_frame {
                            DispatchFrame::Terminal {
                                frame,
                                outcome_code,
                                detail,
                            } => {
                                let (frame, outcome_code) = cap_compliant_terminal(
                                    frame,
                                    outcome_code,
                                    peer_max_body_bytes,
                                );
                                let detail = audit_module_error_detail(outcome_code, detail);
                                (frame, outcome_code, detail, true, false)
                            }
                            DispatchFrame::NotDispatched { frame } => {
                                (frame, "fed_target_unavailable", None, true, true)
                            }
                            DispatchFrame::Ambiguous => {
                                let (frame, outcome_code) = control_terminal(
                                    &settlement_effect,
                                    FED_DISPATCH_AMBIGUOUS,
                                    "local dispatch outcome is unknown",
                                );
                                (frame, outcome_code, None, false, false)
                            }
                        };
                    let settled =
                        settlement_hold.as_ref().is_some_and(|hold| hold.end()) && should_settle;
                    if settled {
                        if let Err(error) = audit.settle(
                            settlement_admission.as_ref(),
                            &settlement_call_meta,
                            &frame,
                            (outcome_code, detail.as_deref()),
                            started.elapsed().as_millis() as u64,
                            not_dispatched,
                        ) {
                            if !settlement_admission
                                .abandon_admitted(&settlement_peer_fingerprint, &settlement_effect)
                            {
                                tracing::error!(target: "forwarder", effect_id = %settlement_effect,
                                    "the queue of the call ledger refused to release a call");
                            }
                            tracing::error!(target: "forwarder", effect_id = %settlement_effect,
                                %error,
                                "could not record the outcome of a call in the call ledger");
                            // Dispatch ran, but its outcome is not durable. Keep the
                            // admitted row and notify the caller without claiming success.
                            return (
                                control_terminal(
                                    &settlement_effect,
                                    FED_DISPATCH_AMBIGUOUS,
                                    "local dispatch outcome could not be recorded",
                                )
                                .0,
                                false,
                            );
                        }
                    } else {
                        audit.append_allowed();
                        if !settlement_admission
                            .abandon_admitted(&settlement_peer_fingerprint, &settlement_effect)
                        {
                            tracing::error!(target: "forwarder", effect_id = %settlement_effect,
                                "the queue of the call ledger refused to release a call");
                        }
                    }
                    // A terminal that should have been recorded but was not
                    // (the registry no longer tracked the call) must not go
                    // out: the peer would settle an outcome, or a proof of
                    // non-dispatch, that the ledger does not hold.
                    if should_settle && !settled {
                        let message = if not_dispatched {
                            "non-dispatch proof could not be recorded"
                        } else {
                            "local dispatch outcome could not be recorded"
                        };
                        return (
                            control_terminal(&settlement_effect, FED_DISPATCH_AMBIGUOUS, message).0,
                            false,
                        );
                    }
                    (frame, settled)
                })
                .await;

                match settlement {
                    Ok((frame, settled)) => {
                        #[cfg(any(test, feature = "fault-hooks"))]
                        if settled {
                            store
                                .fault_hooks()
                                .check(FaultPoint::AfterOutcomeFsyncBeforeTerminalSend);
                        }
                        #[cfg(not(any(test, feature = "fault-hooks")))]
                        let _ = settled;
                        let frame = frame.with_wire_handoff(wire_handoff.take());
                        let _ = out.send(frame).await;
                    }
                    Err(error) => {
                        tracing::error!(target: "forwarder", effect_id = %effect, %error,
                            "the task that records the outcome of a call failed");
                        if let Some(hold) = &registry_hold {
                            hold.end();
                        }
                        if !admission.abandon_admitted(&peer_fingerprint, &effect) {
                            tracing::error!(target: "forwarder", effect_id = %effect,
                                "the queue of the call ledger refused to release a call");
                        }
                        let frame = control_terminal(
                            &effect,
                            FED_DISPATCH_AMBIGUOUS,
                            "local dispatch outcome could not be recorded",
                        )
                        .0
                        .with_wire_handoff(wire_handoff.take());
                        let _ = out.send(frame).await;
                    }
                }
            }
            TerminalChoice::Deadline | TerminalChoice::Cancelled | TerminalChoice::Shutdown => {
                // These advisories end only the wire arm. The admitted mutation
                // keeps running to its own terminal, which is recorded below, so
                // no loopback CANCEL is sent here: one would abort a mutation
                // mid-flight and leave its real effect unknown (fed-wire.md
                // §8.6, §8.7 and §9). Only the dispatch bound cancels it.
                let (frame, _outcome_code) = match outcome {
                    TerminalChoice::Deadline => {
                        control_terminal(&effect, "fed_deadline", "deadline exceeded")
                    }
                    TerminalChoice::Cancelled => {
                        control_terminal(&effect, "fed_cancelled", "cancelled")
                    }
                    TerminalChoice::Shutdown => {
                        control_terminal(&effect, "fed_session_closed", SESSION_ENDED_MESSAGE)
                    }
                    _ => unreachable!(),
                };

                if let Some(hold) = &registry_hold {
                    hold.end();
                }
                let frame = frame.with_wire_handoff(wire_handoff.take());
                let _ = out.send(frame).await;

                match tokio::select! {
                    outcome = &mut dispatch_task => Some(outcome),
                    () = &mut bound_sleep => None,
                } {
                    Some(outcome) => {
                        drop(execution_permit.take());
                        // The peer already received a timeout, cancellation
                        // or session-close notification, so this call is no
                        // longer tracked as in flight. Its local dispatch
                        // still runs: record the eventual result and its audit
                        // together, even if the async waiter is dropped.
                        if let Err(error) = ledger_completion_unit(move || {
                            // As above: dropped once the outcome is recorded.
                            let _running = running;
                            let audit = LedgeredAudit {
                                store: &store,
                                peer_fingerprint: &peer_fingerprint,
                                effect: &effect,
                                module: &module,
                                tool: &call_name,
                                payload_len,
                            };
                            match late_joined_dispatch_frame(&effect, &module, outcome, true) {
                                Some(DispatchFrame::Terminal {
                                    frame,
                                    outcome_code,
                                    detail,
                                }) => {
                                    let (frame, outcome_code) = cap_compliant_terminal(
                                        frame,
                                        outcome_code,
                                        peer_max_body_bytes,
                                    );
                                    let detail = audit_module_error_detail(outcome_code, detail);
                                    if let Err(error) = audit.settle(
                                        admission.as_ref(),
                                        &call_meta,
                                        &frame,
                                        (outcome_code, detail.as_deref()),
                                        started.elapsed().as_millis() as u64,
                                        false,
                                    ) {
                                        if !admission.abandon_admitted(&peer_fingerprint, &effect) {
                                            tracing::error!(target: "forwarder",
                                                effect_id = %effect,
                                                "the queue of the call ledger refused to release a call");
                                        }
                                        tracing::error!(target: "forwarder", effect_id = %effect,
                                            %error,
                                            "could not record the late outcome of a call in the call ledger");
                                    }
                                }
                                Some(DispatchFrame::NotDispatched { frame }) => {
                                    if let Err(error) = audit.settle(
                                        admission.as_ref(), &call_meta, &frame,
                                        ("fed_target_unavailable", None),
                                        started.elapsed().as_millis() as u64, true,
                                    ) {
                                        log_refused_abandon(admission.abandon_admitted(&peer_fingerprint, &effect), &effect);
                                        tracing::error!(target: "forwarder", %error,
                                            "could not record that a late call was not dispatched");
                                    }
                                }
                                Some(DispatchFrame::Ambiguous) | None => {
                                    audit.append_allowed();
                                    if !admission.abandon_admitted(&peer_fingerprint, &effect) {
                                        tracing::error!(target: "forwarder", effect_id = %effect,
                                            "the queue of the call ledger refused to release a call");
                                    }
                                }
                            }
                        })
                        .await
                        {
                            tracing::error!(target: "forwarder", %error,
                                "the task that records a late outcome failed");
                        }
                    }
                    None => {
                        // No outcome is recorded from here on, so a status
                        // query must not wait for one.
                        drop(running);
                        // The bound abandons the call. CANCEL first, while the call is
                        // still pending, then drop it (fed-wire.md §8.7). The peer
                        // already has its advisory, so nothing more goes on the wire.
                        dispatch.cancel(&effect).await;
                        dispatch_task.abort();
                        let _ = (&mut dispatch_task).await;
                        drop(execution_permit.take());
                        if let Err(error) = ledger_completion_unit(move || {
                            append_allowed_audit(
                                &store,
                                &peer_fingerprint,
                                &effect,
                                &module,
                                &call_name,
                                payload_len,
                            );
                            log_refused_abandon(
                                admission.abandon_admitted(&peer_fingerprint, &effect),
                                &effect,
                            );
                        })
                        .await
                        {
                            tracing::error!(target: "forwarder", %error,
                                "the task that completes an expired call failed");
                        }
                    }
                }
            }
            TerminalChoice::BoundExpired => {
                // No outcome is recorded from here on, so a status query must
                // not wait for one.
                drop(running);
                // The bound abandons the call before any advisory reached the
                // peer (its deadline is longer than the bound). CANCEL first,
                // while the call is still pending, then drop it.
                dispatch.cancel(&effect).await;
                dispatch_task.abort();
                let _ = (&mut dispatch_task).await;
                drop(execution_permit.take());
                // Tell the peer now instead of leaving it waiting for its own
                // deadline. `fed_dispatch_ambiguous` settles nothing: the row
                // stays in the orphan set and reconciliation serves the truth
                // (fed-wire.md §8.7).
                let advisory = control_terminal(
                    &effect,
                    FED_DISPATCH_AMBIGUOUS,
                    "local dispatch bound reached; outcome is unknown",
                )
                .0
                .with_wire_handoff(wire_handoff.take());
                if let Err(error) = ledger_completion_unit(move || {
                    append_allowed_audit(
                        &store,
                        &peer_fingerprint,
                        &effect,
                        &module,
                        &call_name,
                        payload_len,
                    );
                    if let Some(hold) = &registry_hold {
                        hold.end();
                    }
                    log_refused_abandon(
                        admission.abandon_admitted(&peer_fingerprint, &effect),
                        &effect,
                    );
                })
                .await
                {
                    tracing::error!(target: "forwarder", %error,
                        "the task that completes an expired call failed");
                }
                let _ = out.send(advisory).await;
            }
        }
    }

    /// Best-effort cancel (§8.6): flip the in-flight token; unknown/settled
    /// effects are a no-op, never an error.
    ///
    /// The session calls this from the same frame loop that awaits
    /// [`Forwarder::on_session_call_at`], so in production it never runs while
    /// that call's admission is pending; see that method for why. Pending
    /// admissions are still cancelled here for a caller that runs both
    /// concurrently.
    pub fn on_cancel(&self, effect: &EffectRef) {
        let tokens = self
            .effect_registry
            .cancellations(effect, self.session_owner);
        for token in tokens {
            token.cancel();
        }
    }

    /// Partition/shutdown teardown (§9): every in-flight effect settles
    /// through its own task's Shutdown/Cancelled arm.
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Membership drain deliberately does not cancel admitted work. Existing
    /// dispatch tasks keep their ledger_dispatch_max bound and emit their
    /// terminal; this wait only keeps the serving owner alive until they finish.
    #[cfg(test)]
    pub(crate) async fn drain_until(&self, deadline: Instant) {
        loop {
            if self.in_flight() == 0 {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
        }
    }

    /// In-flight count (health reporting).
    pub fn in_flight(&self) -> usize {
        self.effect_registry.in_flight_for(self.session_owner)
    }

    /// Refusal before the effect was admitted to in-flight (duplicate/busy or
    /// a ledger/ring refusal): audit + typed error frame, nothing else.
    async fn refuse(
        &self,
        peer: &Peer,
        call: &InboundCall,
        canonical_name: &str,
        code: &str,
        message: &str,
    ) -> OutboundCallFrame {
        self.refuse_with_payload_len(peer, call, canonical_name, code, message, None, None)
            .await
    }

    /// Record a refusal without storing its body or message. A framed call's
    /// known payload length stays in the audit detail alongside the code. A
    /// proven `reason` also goes into the error body's `detail` and the audit
    /// detail, while the audit decision and outcome keep `code`.
    ///
    /// The frame carries its audit row: the session queues it on its audit
    /// queue, which writes the row before the frame reaches the wire, so the
    /// session's frame loop never waits for the store here.
    #[allow(clippy::too_many_arguments)]
    async fn refuse_with_payload_len(
        &self,
        peer: &Peer,
        call: &InboundCall,
        canonical_name: &str,
        code: &str,
        message: &str,
        payload_len: Option<usize>,
        reason: Option<FinalStartRefusalReason>,
    ) -> OutboundCallFrame {
        tracing::info!(target: "forwarder", peer_id = %peer.public_key.fingerprint(),
            name = %fed_core::pairing::display_safe(&peer.name), module_name = %call.module,
            operation = canonical_name.is_empty().then(|| call.operation_for_refusal_log()).flatten().as_deref().unwrap_or(canonical_name),
            code,
            "refused a call from a peer");
        let frame = OutboundCallFrame::error(&call.effect, code, message);
        let reason = reason.and_then(FinalStartRefusalReason::wire_name);
        let frame = match reason {
            Some(reason) => OutboundCallFrame {
                body: serde_json::to_vec(&serde_json::json!({
                    "code": code,
                    "message": message,
                    "detail": { "reason": reason },
                }))
                .expect("error body serialization cannot fail"),
                ..frame
            },
            None => frame,
        };
        let audit_detail = match reason {
            Some(reason) => {
                let mut detail: Value =
                    serde_json::from_str(&AuditEvent::refusal_detail(code, payload_len))
                        .expect("refusal audit detail is a JSON object");
                detail["reason"] = serde_json::Value::from(reason);
                detail.to_string()
            }
            None => AuditEvent::refusal_detail(code, payload_len),
        };
        let event = self.audit_event(
            &call.effect,
            &call.module,
            canonical_name,
            (code, Some(code)),
            Some(audit_detail),
        );
        cap_compliant_terminal(frame, "fed_internal", self.peer_max_body_bytes)
            .0
            .with_pending_audit(event)
    }

    /// A recorded effect's terminal, replayed. Like a refusal, it carries its
    /// audit row for the session's audit queue to write first.
    async fn replay_recorded(
        &self,
        effect: &EffectRef,
        call: &InboundCall,
        kind: &'static str,
        body: Vec<u8>,
        binary: bool,
    ) -> OutboundCallFrame {
        let event = self.audit_event(effect, &call.module, "", ("replayed", Some(kind)), None);
        let body_omitted = body.len() as u64 > self.peer_max_body_bytes;
        OutboundCallFrame {
            effect: effect.clone(),
            kind,
            body: if body_omitted { Vec::new() } else { body },
            binary: binary && kind == "response" && !body_omitted,
            body_omitted,
            wire_handoff: None,
            pending_audit: None,
        }
        .with_pending_audit(event)
    }

    /// The audit row for a refusal or a replay of this session's peer.
    fn audit_event(
        &self,
        effect: &EffectRef,
        module: &str,
        tool: &str,
        (decision, outcome): (&str, Option<&str>),
        detail: Option<String>,
    ) -> AuditEvent {
        AuditEvent {
            ts_unix_ms: now_unix_ms(),
            peer_fingerprint: self.peer_fingerprint.clone(),
            incarnation: effect.incarnation.clone(),
            seq: effect.seq,
            module: module.to_string(),
            tool: tool.to_string(),
            decision: decision.to_string(),
            outcome: outcome.map(str::to_string),
            duration_ms: None,
            detail,
        }
    }
}

enum TerminalChoice {
    Dispatched(DispatchOutcome),
    Deadline,
    Cancelled,
    Shutdown,
    BoundExpired,
}

enum DispatchFrame {
    NotDispatched {
        frame: OutboundCallFrame,
    },
    Terminal {
        frame: OutboundCallFrame,
        outcome_code: &'static str,
        detail: Option<String>,
    },
    Ambiguous,
}

const AUDIT_DETAIL_MAX_BYTES: usize = 128;
// When a message is present, reserve half the detail budget for the code. The
// message receives the remaining bytes after the ": " separator, so it can
// never crowd the code out of the audit detail.
const AUDIT_DETAIL_CODE_MAX_BYTES: usize = AUDIT_DETAIL_MAX_BYTES / 2;
const AUDIT_DETAIL_SEPARATOR: &str = ": ";

/// The two ErrorBody fields the relay needs without materializing module data it
/// will otherwise pass through untouched.
#[derive(Default)]
struct ModuleErrorMetadata {
    code: Option<String>,
    message: Option<String>,
}

struct ModuleErrorMetadataSeed;

impl<'de> DeserializeSeed<'de> for ModuleErrorMetadataSeed {
    type Value = ModuleErrorMetadata;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(ModuleErrorMetadataVisitor)
    }
}

struct ModuleErrorMetadataVisitor;

impl<'de> Visitor<'de> for ModuleErrorMetadataVisitor {
    type Value = ModuleErrorMetadata;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a module ErrorBody JSON object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut metadata = ModuleErrorMetadata::default();
        while let Some(field) = map.next_key_seed(ModuleErrorFieldSeed)? {
            match field {
                ModuleErrorField::Code => {
                    metadata.code = map.next_value_seed(ModuleErrorTextSeed)?
                }
                ModuleErrorField::Message => {
                    metadata.message = map.next_value_seed(ModuleErrorTextSeed)?;
                }
                ModuleErrorField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(metadata)
    }
}

enum ModuleErrorField {
    Code,
    Message,
    Other,
}

struct ModuleErrorFieldSeed;

impl<'de> DeserializeSeed<'de> for ModuleErrorFieldSeed {
    type Value = ModuleErrorField;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_identifier(ModuleErrorFieldVisitor)
    }
}

struct ModuleErrorFieldVisitor;

impl Visitor<'_> for ModuleErrorFieldVisitor {
    type Value = ModuleErrorField;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a module ErrorBody JSON member name")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(match value {
            "code" => ModuleErrorField::Code,
            "message" => ModuleErrorField::Message,
            _ => ModuleErrorField::Other,
        })
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(match value.as_str() {
            "code" => ModuleErrorField::Code,
            "message" => ModuleErrorField::Message,
            _ => ModuleErrorField::Other,
        })
    }
}

struct ModuleErrorTextSeed;

impl<'de> DeserializeSeed<'de> for ModuleErrorTextSeed {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(ModuleErrorTextVisitor)
    }
}

struct ModuleErrorTextVisitor;

impl<'de> Visitor<'de> for ModuleErrorTextVisitor {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Some(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Some(value))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while sequence.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

fn parse_module_error_metadata(body: &[u8]) -> Option<ModuleErrorMetadata> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let parsed = ModuleErrorMetadataSeed
        .deserialize(&mut deserializer)
        .and_then(|metadata| {
            deserializer.end()?;
            Ok(metadata)
        });
    parsed.ok()
}

fn bounded_utf8_prefix(value: &str, max_bytes: usize) -> String {
    let mut end = value.len().min(max_bytes);
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn bounded_module_error_detail(metadata: &ModuleErrorMetadata) -> Option<String> {
    let code = metadata.code.as_deref()?;
    let Some(message) = metadata
        .message
        .as_deref()
        .filter(|message| !message.is_empty())
    else {
        // When no message is supplied, keep `detail` as the code alone and
        // allow the code to use the full detail budget.
        return Some(bounded_utf8_prefix(code, AUDIT_DETAIL_MAX_BYTES));
    };

    let code = bounded_utf8_prefix(code, AUDIT_DETAIL_CODE_MAX_BYTES);
    let message_budget = AUDIT_DETAIL_MAX_BYTES
        .saturating_sub(code.len())
        .saturating_sub(AUDIT_DETAIL_SEPARATOR.len());
    let message = bounded_utf8_prefix(message, message_budget);
    if message.is_empty() {
        Some(code)
    } else {
        Some(format!("{code}{AUDIT_DETAIL_SEPARATOR}{message}"))
    }
}

/// The audit `detail` for a module error body: its code and a bounded prefix
/// of its message, as call rows record them. `None` when the body has no
/// string code.
pub(crate) fn module_error_audit_detail(body: &[u8]) -> Option<String> {
    parse_module_error_metadata(body)
        .as_ref()
        .and_then(bounded_module_error_detail)
}

fn reserved_module_error_body(metadata: &ModuleErrorMetadata) -> Vec<u8> {
    let code = metadata
        .code
        .as_deref()
        .expect("reserved module error body requires a code");
    // Members are written in this order, code then message then detail, as
    // the fed-subscriptions-v1 vectors pin these bytes. A `json!` object would
    // sort its keys and put `detail` before `message`.
    #[derive(serde::Serialize)]
    struct Wrapped<'a> {
        code: &'static str,
        message: &'static str,
        detail: Detail<'a>,
    }
    #[derive(serde::Serialize)]
    struct Detail<'a> {
        code: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        message: Option<&'a str>,
    }

    // This detail is serving-authored: the relay, rather than the module,
    // attests which reserved code and message it observed before wrapping it.
    serde_json::to_vec(&Wrapped {
        code: "executor_error",
        message: "module used a reserved federation error code",
        detail: Detail {
            code,
            message: metadata.message.as_deref(),
        },
    })
    .expect("reserved module error serialization cannot fail")
}

/// A module's error body as it is relayed to a peer, for a call's `error`
/// terminal or a subscription's `end {module_error}`. A module may not author a
/// `fed_` code, which belongs to the federation layer, so such a body is
/// rewrapped as a serving-authored `executor_error`; any other body is relayed
/// verbatim.
pub(crate) fn relayed_module_error_body(body: Vec<u8>) -> Vec<u8> {
    match parse_module_error_metadata(&body) {
        Some(metadata) if matches!(metadata.code.as_deref(), Some(code) if code.starts_with("fed_")) => {
            reserved_module_error_body(&metadata)
        }
        _ => body,
    }
}

/// The serving-authored error body that replaces a terminal body larger than
/// the peer's advertised `max_body_bytes`.
pub(crate) fn body_too_large_error_body(body_len: u64, peer_max_body_bytes: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "code": "fed_body_too_large",
        "message": body_too_large_message(body_len, peer_max_body_bytes),
    }))
    .expect("error body serialization cannot fail")
}

fn body_too_large_message(body_len: u64, peer_max_body_bytes: u64) -> String {
    format!("result ({body_len} bytes) exceeds the peer's advertised cap ({peer_max_body_bytes})")
}
/// The unledgered `fed_target_unavailable` error body.
///
/// Without a hint this is byte-identical to the plain two-field error body
/// every other fed-layer error uses. With one, the hint becomes a
/// serving-authored `detail`, the same shape `reserved_module_error_body`
/// uses; only the closed fields of [`HostRefusalHint`] can appear in it.
pub(crate) fn target_unavailable_error_body(hint: Option<&HostRefusalHint>) -> Vec<u8> {
    let body = match hint {
        Some(hint) => serde_json::json!({
            "code": FED_TARGET_UNAVAILABLE,
            "message": TARGET_UNAVAILABLE_MESSAGE,
            "detail": hint,
        }),
        None => serde_json::json!({
            "code": FED_TARGET_UNAVAILABLE,
            "message": TARGET_UNAVAILABLE_MESSAGE,
        }),
    };
    serde_json::to_vec(&body).expect("target unavailable error serialization cannot fail")
}

async fn ledger_completion_unit<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, crate::blocking::BlockingTaskFailed> {
    crate::blocking::run_blocking("ledger completion", work).await
}

/// Human-readable text for the `fed_session_closed` terminal.
///
/// The terminal means one peer SESSION ended with calls still in flight: the
/// token behind it is `Forwarder::shutdown`, and a `Forwarder` is built per
/// session, so the daemon is unaffected. It was previously emitted as
/// `fed_shutdown`, which read as process shutdown and sent readers to the wrong
/// subsystem.
///
/// The message is not redundant with the code. A code can only name a
/// condition; this says which session and when, which is what a reader needs in
/// order to stop looking at the process.
const SESSION_ENDED_MESSAGE: &str = "this peer session ended while the call was in flight";

fn audit_module_error_detail(outcome_code: &str, detail: Option<String>) -> Option<String> {
    if outcome_code == "module_error" {
        detail
    } else {
        None
    }
}

fn joined_dispatch_outcome(
    outcome: Result<DispatchOutcome, tokio::task::JoinError>,
) -> DispatchOutcome {
    match outcome {
        Ok(outcome) => outcome,
        Err(error) => DispatchOutcome::Ambiguous(format!("dispatch task failed: {error}")),
    }
}

fn late_joined_dispatch_frame(
    effect: &EffectRef,
    module: &str,
    outcome: Result<DispatchOutcome, tokio::task::JoinError>,
    ledgered: bool,
) -> Option<DispatchFrame> {
    match outcome {
        Ok(outcome) => Some(dispatch_outcome_to_frame(effect, module, outcome, ledgered)),
        Err(error) if error.is_cancelled() => None,
        Err(error) => Some(dispatch_outcome_to_frame(
            effect,
            module,
            DispatchOutcome::Ambiguous(format!(
                "late dispatch task failed after a wire terminal: {error}"
            )),
            ledgered,
        )),
    }
}

fn dispatch_outcome_to_frame(
    effect: &EffectRef,
    module: &str,
    outcome: DispatchOutcome,
    ledgered: bool,
) -> DispatchFrame {
    let outcome = if ledgered && matches!(outcome, DispatchOutcome::NotExposed) {
        DispatchOutcome::NotDispatched(
            "peer identity no longer permits the route".to_string(),
            None,
        )
    } else {
        outcome
    };
    let (frame, outcome_code, detail) = match outcome {
        DispatchOutcome::NotDispatched(detail, hint) => {
            tracing::warn!(target: "forwarder", module_name = %module, %detail,
                "a call provably did not reach its module");
            let frame = OutboundCallFrame {
                effect: effect.clone(),
                kind: "error",
                body: target_unavailable_error_body(hint.as_ref()),
                binary: false,
                body_omitted: false,
                wire_handoff: None,
                pending_audit: None,
            };
            if ledgered {
                return DispatchFrame::NotDispatched { frame };
            }
            (frame, "fed_target_unavailable", None)
        }
        DispatchOutcome::NotExposed => (
            OutboundCallFrame::error(
                effect,
                "fed_not_exposed",
                "consumed services require a computer peer route",
            ),
            "fed_not_exposed",
            None,
        ),
        DispatchOutcome::Response {
            body: bytes,
            binary,
        } => (
            OutboundCallFrame {
                effect: effect.clone(),
                kind: "response",
                body: bytes,
                binary,
                body_omitted: false,
                wire_handoff: None,
                pending_audit: None,
            },
            "response",
            None,
        ),
        DispatchOutcome::ModuleError(bytes) => {
            let metadata = parse_module_error_metadata(&bytes);
            let detail = metadata.as_ref().and_then(bounded_module_error_detail);
            let body = match metadata.as_ref() {
                Some(metadata)
                    if metadata
                        .code
                        .as_deref()
                        .is_some_and(|code| code.starts_with("fed_")) =>
                {
                    reserved_module_error_body(metadata)
                }
                _ => bytes,
            };
            (
                OutboundCallFrame {
                    effect: effect.clone(),
                    kind: "error",
                    binary: false,
                    body,
                    body_omitted: false,
                    wire_handoff: None,
                    pending_audit: None,
                },
                "module_error",
                detail,
            )
        }
        DispatchOutcome::BuiltinError { code, message } => {
            (OutboundCallFrame::error(effect, code, &message), code, None)
        }
        DispatchOutcome::BuiltinErrorDetail {
            code,
            message,
            detail,
        } => {
            let mut frame = OutboundCallFrame::error(effect, code, &message);
            frame.body = serde_json::to_vec(
                &serde_json::json!({"code": code, "message": message, "detail": detail}),
            )
            .expect("serialize built-in error");
            (frame, code, None)
        }
        DispatchOutcome::Unavailable(detail, hint) => {
            tracing::warn!(target: "forwarder", module_name = %module, %detail,
                "the module of a call is unavailable");
            if ledgered {
                // An unavailable target alone says nothing about earlier attempts.
                // Only NotDispatched carries a whole-call proof.
                return DispatchFrame::Ambiguous;
            }
            (
                OutboundCallFrame {
                    effect: effect.clone(),
                    kind: "error",
                    body: target_unavailable_error_body(hint.as_ref()),
                    binary: false,
                    body_omitted: false,
                    wire_handoff: None,
                    pending_audit: None,
                },
                "fed_target_unavailable",
                None,
            )
        }
        DispatchOutcome::Internal(detail) => {
            tracing::warn!(target: "forwarder", module_name = %module, %detail,
                "an internal error stopped a call on its way to its module");
            if ledgered {
                return DispatchFrame::Ambiguous;
            }
            (
                OutboundCallFrame::error(effect, "fed_internal", "internal error"),
                "fed_internal",
                None,
            )
        }
        DispatchOutcome::Ambiguous(detail) => {
            tracing::warn!(target: "forwarder", module_name = %module, %detail,
                "it is unknown whether a module ran a call");
            return DispatchFrame::Ambiguous;
        }
    };
    DispatchFrame::Terminal {
        frame,
        outcome_code,
        detail,
    }
}

/// Whether the calling machine settles a ledgered call refused with `code` as
/// never run (`ledgered_terminal_disposition` in `cortexkit-fed-client`, which
/// a test keeps this list equal to).
fn refusal_proves_never_ran(code: &str) -> bool {
    matches!(
        code,
        "fed_not_exposed"
            | "fed_unknown_module"
            | "fed_bad_call"
            | "fed_claim_unsupported"
            | FED_PAYLOAD_NOT_ACCEPTED
            | FED_PAYLOAD_TOO_LARGE
            | "fed_busy"
            | "fed_duplicate_effect"
            | "fed_ledger_full"
            | FED_NOT_READY
            | FED_TARGET_UNAVAILABLE
    )
}

fn cap_compliant_terminal(
    frame: OutboundCallFrame,
    outcome_code: &'static str,
    peer_max_body_bytes: u64,
) -> (OutboundCallFrame, &'static str) {
    let body_len = frame.body.len() as u64;
    if body_len <= peer_max_body_bytes {
        return (frame, outcome_code);
    }

    let effect = frame.effect.clone();
    (
        OutboundCallFrame::error(
            &effect,
            "fed_body_too_large",
            &body_too_large_message(body_len, peer_max_body_bytes),
        ),
        "fed_body_too_large",
    )
}

fn control_terminal(
    effect: &EffectRef,
    code: &'static str,
    message: &'static str,
) -> (OutboundCallFrame, &'static str) {
    (OutboundCallFrame::error(effect, code, message), code)
}

fn allowed_audit_event(
    peer_fingerprint: &str,
    effect: &EffectRef,
    module: &str,
    tool: &str,
    payload_len: Option<usize>,
) -> AuditEvent {
    AuditEvent {
        ts_unix_ms: now_unix_ms(),
        peer_fingerprint: peer_fingerprint.to_string(),
        incarnation: effect.incarnation.clone(),
        seq: effect.seq,
        module: module.to_string(),
        tool: tool.to_string(),
        decision: "allowed".to_string(),
        outcome: None,
        duration_ms: None,
        detail: payload_audit_detail(payload_len, None),
    }
}

/// The audit `detail` of a framed call: its payload length, then any other
/// detail (a module error's code and message). The payload bytes are never
/// recorded. A JSON call (`payload_len` of `None`) keeps `detail` unchanged.
/// The result stays within [`AUDIT_DETAIL_MAX_BYTES`] plus the length prefix.
fn payload_audit_detail(payload_len: Option<usize>, detail: Option<String>) -> Option<String> {
    let Some(payload_len) = payload_len else {
        return detail;
    };
    let prefix = format!("payload_bytes={payload_len}");
    Some(match detail {
        None => prefix,
        Some(detail) => format!("{prefix}; {detail}"),
    })
}

fn append_allowed_audit(
    store: &FedStore,
    peer_fingerprint: &str,
    effect: &EffectRef,
    module: &str,
    tool: &str,
    payload_len: Option<usize>,
) {
    let event = allowed_audit_event(peer_fingerprint, effect, module, tool, payload_len);
    if let Err(error) = store.append_audit(&event) {
        tracing::error!(target: "forwarder", %error, "could not write an audit row");
    }
}

fn settled_audit_event(
    peer_fingerprint: &str,
    effect: &EffectRef,
    module: &str,
    tool: &str,
    outcome: (&str, Option<&str>),
    duration_ms: u64,
) -> AuditEvent {
    let (outcome, detail) = outcome;
    AuditEvent {
        ts_unix_ms: now_unix_ms(),
        peer_fingerprint: peer_fingerprint.to_string(),
        incarnation: effect.incarnation.clone(),
        seq: effect.seq,
        module: module.to_string(),
        tool: tool.to_string(),
        decision: "settled".to_string(),
        outcome: Some(outcome.to_string()),
        duration_ms: Some(duration_ms),
        detail: audit_module_error_detail(outcome, detail.map(str::to_string)),
    }
}

/// The audit rows of one ledgered call that has been dispatched.
///
/// Where the `allowed` row belongs: it is written after dispatch, never
/// before. Before dispatch it would cost every ledgered call one more commit
/// (one WAL fsync) on the path to the module. The admitted ledger row, already
/// durable when dispatch starts, is the record that the call may have run, so
/// a crash between dispatch and settlement leaves that row for reconciliation
/// but no audit row for the call.
///
/// When the outcome is recorded, `allowed` and `settled` are written in the
/// outcome's own commit ([`EffectAdmission::settle_audited`]), so a recorded
/// outcome and its audit rows are durable together. When there is no outcome
/// to record (an ambiguous or abandoned dispatch, or a failed record), the
/// `allowed` row is written on its own.
struct LedgeredAudit<'a> {
    store: &'a FedStore,
    peer_fingerprint: &'a str,
    effect: &'a EffectRef,
    module: &'a str,
    tool: &'a str,
    /// A framed call's payload length, recorded on the `allowed` row.
    payload_len: Option<usize>,
}

impl LedgeredAudit<'_> {
    fn append_allowed(&self) {
        append_allowed_audit(
            self.store,
            self.peer_fingerprint,
            self.effect,
            self.module,
            self.tool,
            self.payload_len,
        );
    }

    /// Record `frame` as the call's outcome together with its `allowed` and
    /// `settled` audit rows. On an error the outcome is not durable, and the
    /// `allowed` row has been written on its own.
    fn settle(
        &self,
        admission: &dyn EffectAdmission,
        call: &CallMeta,
        frame: &OutboundCallFrame,
        outcome: (&str, Option<&str>),
        duration_ms: u64,
        not_dispatched: bool,
    ) -> Result<(), String> {
        let rows = [
            allowed_audit_event(
                self.peer_fingerprint,
                self.effect,
                self.module,
                self.tool,
                self.payload_len,
            ),
            settled_audit_event(
                self.peer_fingerprint,
                self.effect,
                self.module,
                self.tool,
                outcome,
                duration_ms,
            ),
        ];
        let result = if not_dispatched {
            admission
                .not_dispatched_audited(self.peer_fingerprint, call, &rows)
                .map(|()| true)
        } else {
            admission.settle_audited(
                self.peer_fingerprint,
                call,
                frame.kind,
                &frame.body,
                frame.binary,
                &rows,
            )
        };
        match result {
            Ok(true) => Ok(()),
            Ok(false) => {
                if let Err(error) = self.store.append_audit_batch(&rows) {
                    tracing::error!(target: "forwarder", %error,
                        "could not write the audit rows of a call");
                }
                Ok(())
            }
            Err(error) => {
                self.append_allowed();
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subc::LocalCatalog;
    use crate::{
        ledger::LedgerAdmission,
        store::{FaultPoint, LedgerAnswer, LedgerMeta},
    };
    use cortexkit_store::{StorageBackend, StorageDescriptor};
    use fed_core::{
        catalog::{LocalModule, LocalTool, ManagementOp},
        identity::DeviceKeypair,
        profile::Profile,
        rdv::{choose_session_winner, SessionCandidate, SessionWinner},
    };
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Barrier,
    };

    const INC: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";

    /// How long a test waits for a terminal that must arrive. A hang guard,
    /// not a latency bound: the terminal is written after an audit commit,
    /// whose fsync can take seconds on a loaded machine. The tests using it
    /// assert that a terminal arrives at all; one that never comes still
    /// fails, after this long.
    const TERMINAL_HANG_GUARD: Duration = Duration::from_secs(30);

    mod cancel_propagation {
        include!("forwarder_cancel_propagation_tests.rs");
    }

    mod route_drain {
        include!("forwarder_route_drain_tests.rs");
    }

    mod running_dispatch {
        include!("forwarder_running_dispatch_tests.rs");
    }

    mod restart_wait_tests {
        include!("forwarder_restart_wait_tests.rs");
    }

    mod local_management_policy {
        include!("forwarder_local_management_policy_tests.rs");
    }

    mod consent_key_gate {
        include!("forwarder_consent_key_tests.rs");
    }

    mod admission_offload {
        include!("forwarder_admission_offload_tests.rs");
    }

    mod body_canonical {
        include!("forwarder_body_canonical_tests.rs");
    }

    mod call_handling {
        include!("forwarder_call_handling_tests.rs");
    }

    mod framed_call {
        include!("forwarder_framed_call_tests.rs");
    }

    #[derive(Default)]
    struct UnsupportedClaimDispatch {
        placements: AtomicUsize,
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LocalDispatch for UnsupportedClaimDispatch {
        #[allow(clippy::too_many_arguments)]
        async fn prepare_claim(
            &self,
            _: &str,
            _: CallSurfaceKind,
            _: Option<&Value>,
            _: Option<&Value>,
            _: usize,
            _: usize,
            _: Option<&RouteTargetPin>,
        ) -> Result<PreparedDispatch, &'static str> {
            self.placements.fetch_add(1, Ordering::SeqCst);
            Err("fed_claim_unsupported")
        }
        async fn call(
            &self,
            _: &EffectRef,
            _: &str,
            _: CallSurfaceKind,
            _: Vec<u8>,
            _: bool,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            panic!("refused claim reached dispatch")
        }
        async fn cancel(&self, _: &EffectRef) {}
    }

    #[tokio::test]
    async fn ordinary_unsupported_claim_precedes_quota() {
        let profile = test_peer();
        let (store, dir) = temp_store("unsupported-claim-before-quota");
        let dispatch = Arc::new(UnsupportedClaimDispatch::default());
        let (fwd, mut rx) = ledger_forwarder_with_cap(
            dispatch.clone(),
            store.clone(),
            0,
            0,
            0,
            Duration::from_secs(30),
            2 * 1024 * 1024,
        );
        let main = store.ledger_usage("fp").unwrap();
        let mut call = effects_call(1, "stub", "stub_echo", true);
        call.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
        call.on_behalf_of = Some(json!({"kind":"run", "agent_id":"sage"}));
        fwd.on_call(&profile.peers[0], call.clone()).await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "claim refusal").await),
            "fed_claim_unsupported"
        );
        assert_eq!(dedup_ledger_rows(&dir, &call.effect), 0);
        assert_eq!(store.ledger_usage("fp").unwrap(), main);
        assert_eq!(fwd.drain.ledgered_in_flight(), 0);
        assert_eq!(dispatch.placements.load(Ordering::SeqCst), 1);
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(dir).ok();
    }

    fn inline_forwarder_send_sites(source: &str) -> Vec<String> {
        let boundary = source
            .rfind("\n#[cfg(test)]\nmod tests {")
            .expect("last test module boundary");
        let production = &source[..boundary];
        let mut compact = Vec::with_capacity(production.len());
        let mut source_offsets = Vec::with_capacity(production.len());
        for (offset, byte) in production.bytes().enumerate() {
            if !byte.is_ascii_whitespace() {
                compact.push(byte);
                source_offsets.push(offset);
            }
        }

        let raw_send = b"self.out.send(";
        let mut sites = Vec::new();
        for compact_offset in compact
            .windows(raw_send.len())
            .enumerate()
            .filter_map(|(offset, window)| (window == raw_send).then_some(offset))
        {
            let offset = source_offsets[compact_offset];
            let fn_offset = production[..offset]
                .rfind("fn ")
                .expect("every inline forwarder send sits inside a named function");
            let name: String = production[fn_offset + 3..]
                .chars()
                .take_while(|character| character.is_alphanumeric() || *character == '_')
                .collect();
            assert!(
                !name.is_empty(),
                "could not name the function containing an inline forwarder send"
            );

            let fn_line_start = production[..fn_offset]
                .rfind('\n')
                .map_or(0, |line| line + 1);
            let test_gated = production[..fn_line_start]
                .lines()
                .rev()
                .take_while(|line| {
                    let line = line.trim();
                    line.starts_with('#') || line.starts_with("///") || line.starts_with("//")
                })
                .any(|line| line.trim() == "#[cfg(test)]");
            if !test_gated {
                sites.push(name);
            }
        }
        sites.sort();
        sites
    }

    /// Inline sends can wait on the session task that owns their receiver. This
    /// test verifies that production code has no direct inline output sends;
    /// immediate outputs must instead be returned to the owning session task.
    #[test]
    fn every_inline_forwarder_output_send_is_bounded() {
        // Planted control, checked before the real file. The expected set below
        // is empty, so a scanner that stopped matching would pass vacuously; it
        // must first find an inline send planted in a production function, even
        // when rustfmt splits the call across lines, and skip the same send in a
        // test-only helper and in the test module.
        let planted = "fn planted_inline_send(&self) {\n    self.out\n        .send(frame)\n        .await;\n}\n\
                       #[cfg(test)]\nfn planted_test_helper(&self) {\n    self.out.send(frame).await;\n}\n\
                       \n#[cfg(test)]\nmod tests {\n    fn planted_test(&self) {\n        self.out.send(frame).await;\n    }\n}\n";
        assert_eq!(
            inline_forwarder_send_sites(planted),
            vec!["planted_inline_send".to_string()],
            "the inline-send scanner must find a planted production send and skip test-only code"
        );

        let sites = inline_forwarder_send_sites(include_str!("forwarder.rs"));
        let expected: Vec<String> = Vec::new();
        assert_eq!(
            sites, expected,
            "the inline forwarder output send set changed: found {sites:?}. Route each new \
             `self.out.send(..).await` through the bounded path so the owning session task can \
             keep draining forwarder outputs. Extending this list only to make this test pass is \
             the WRONG response by default. If a send genuinely cannot use the bounded path, \
             explain why at its call site and deliberately extend this list."
        );
    }

    fn effect(seq: u64) -> EffectRef {
        EffectRef {
            incarnation: INC.to_string(),
            seq,
        }
    }

    #[derive(Clone)]
    enum DispatchPlan {
        Finish(DispatchOutcome),
        Never,
        Panic,
    }

    /// Scripted dispatch: counts calls, optionally delays, and can either
    /// return a fixed outcome or stay pending until the forwarder aborts it.
    struct FakeDispatch {
        calls: AtomicUsize,
        cancels: AtomicUsize,
        observed: StdMutex<Vec<(String, CallSurfaceKind, Vec<u8>)>>,
        /// The `framed` flag of each dispatch, in call order.
        framed: StdMutex<Vec<bool>>,
        delay: Duration,
        plan: DispatchPlan,
    }

    impl FakeDispatch {
        fn quick(outcome: DispatchOutcome) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cancels: AtomicUsize::new(0),
                observed: StdMutex::new(Vec::new()),
                framed: StdMutex::new(Vec::new()),
                delay: Duration::ZERO,
                plan: DispatchPlan::Finish(outcome),
            }
        }

        fn slow(outcome: DispatchOutcome, delay: Duration) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cancels: AtomicUsize::new(0),
                observed: StdMutex::new(Vec::new()),
                framed: StdMutex::new(Vec::new()),
                delay,
                plan: DispatchPlan::Finish(outcome),
            }
        }

        fn never() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cancels: AtomicUsize::new(0),
                observed: StdMutex::new(Vec::new()),
                framed: StdMutex::new(Vec::new()),
                delay: Duration::ZERO,
                plan: DispatchPlan::Never,
            }
        }

        fn panics() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cancels: AtomicUsize::new(0),
                observed: StdMutex::new(Vec::new()),
                framed: StdMutex::new(Vec::new()),
                delay: Duration::ZERO,
                plan: DispatchPlan::Panic,
            }
        }

        fn observed(&self) -> Vec<(String, CallSurfaceKind, Vec<u8>)> {
            self.observed
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }
    }

    #[async_trait::async_trait]
    impl LocalDispatch for FakeDispatch {
        async fn call(
            &self,
            _effect: &EffectRef,
            module: &str,
            surface: CallSurfaceKind,
            body: Vec<u8>,
            framed: bool,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.observed
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((module.to_string(), surface, body));
            self.framed
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(framed);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            match &self.plan {
                DispatchPlan::Finish(outcome) => outcome.clone(),
                DispatchPlan::Never => std::future::pending().await,
                DispatchPlan::Panic => panic!("scripted dispatch task panic"),
            }
        }

        async fn cancel(&self, _effect: &EffectRef) {
            self.cancels.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Dispatch helper that announces entry and waits for the test to release
    /// it, keeping the real outcome from completing until the asserted terminal
    /// path has been observed.
    struct ControlledDispatch {
        calls: AtomicUsize,
        cancels: AtomicUsize,
        call_entered: Semaphore,
        release_call: Semaphore,
        outcome: DispatchOutcome,
    }

    impl ControlledDispatch {
        fn new(outcome: DispatchOutcome) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cancels: AtomicUsize::new(0),
                call_entered: Semaphore::new(0),
                release_call: Semaphore::new(0),
                outcome,
            }
        }

        async fn wait_call_entered(&self) {
            tokio::time::timeout(TEST_EVENT_DEADLINE, self.call_entered.acquire())
                .await
                .expect("timed out waiting for the held dispatch to be entered")
                .expect("dispatch entry gate must remain open")
                .forget();
        }

        fn release_call(&self) {
            self.release_call.add_permits(1);
        }
    }

    #[async_trait::async_trait]
    impl LocalDispatch for ControlledDispatch {
        async fn call(
            &self,
            _effect: &EffectRef,
            _module: &str,
            _surface: CallSurfaceKind,
            _body: Vec<u8>,
            _framed: bool,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.call_entered.add_permits(1);
            self.release_call
                .acquire()
                .await
                .expect("dispatch release gate must remain open")
                .forget();
            self.outcome.clone()
        }

        async fn cancel(&self, _effect: &EffectRef) {
            self.cancels.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ShutdownGatedDispatch {
        calls: AtomicUsize,
        call_entered: Semaphore,
        cancel_entered: Semaphore,
        release_cancel: Semaphore,
    }

    impl ShutdownGatedDispatch {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                call_entered: Semaphore::new(0),
                cancel_entered: Semaphore::new(0),
                release_cancel: Semaphore::new(0),
            }
        }

        async fn wait_call_entered(&self) {
            self.call_entered
                .acquire()
                .await
                .expect("call gate must remain open")
                .forget();
        }

        async fn wait_cancel_entered(&self) {
            self.cancel_entered
                .acquire()
                .await
                .expect("cancel gate must remain open")
                .forget();
        }

        fn release_cancel(&self) {
            self.release_cancel.add_permits(1);
        }
    }

    #[async_trait::async_trait]
    impl LocalDispatch for ShutdownGatedDispatch {
        async fn call(
            &self,
            _effect: &EffectRef,
            _module: &str,
            _surface: CallSurfaceKind,
            _body: Vec<u8>,
            _framed: bool,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.call_entered.add_permits(1);
            std::future::pending().await
        }

        async fn cancel(&self, _effect: &EffectRef) {
            self.cancel_entered.add_permits(1);
            self.release_cancel
                .acquire()
                .await
                .expect("cancel release gate must remain open")
                .forget();
        }
    }

    struct DelayedLedgerAdmission {
        inner: LedgerAdmission,
        delay: Duration,
    }

    struct FailingSettlementAdmission {
        inner: LedgerAdmission,
        panic: bool,
    }

    impl EffectAdmission for FailingSettlementAdmission {
        fn not_dispatched_audited(
            &self,
            _peer_fp: &str,
            _call: &CallMeta,
            _audit: &[AuditEvent],
        ) -> Result<(), String> {
            assert!(!self.panic, "scripted non-dispatch completion panic");
            Err("private storage failure".into())
        }
        fn effect_registry(&self) -> Arc<EffectRegistry> {
            self.inner.effect_registry()
        }

        fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
            self.inner.admit(peer_fp, call)
        }

        fn admit_ledgered(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            reservation_bytes: u64,
            try_acquire: &mut dyn FnMut() -> bool,
        ) -> Result<TypedAdmissionResult, String> {
            self.inner
                .admit_ledgered(peer_fp, call, reservation_bytes, try_acquire)
        }

        fn abandon_admitted(&self, peer_fp: &str, effect: &EffectRef) -> bool {
            self.inner.abandon_admitted(peer_fp, effect)
        }

        fn settle(
            &self,
            _peer_fp: &str,
            _call: &CallMeta,
            _kind: &str,
            _body: &[u8],
            _binary: bool,
        ) -> Result<(), String> {
            assert!(!self.panic, "scripted settlement panic");
            Err("private storage failure".to_string())
        }
    }

    impl DelayedLedgerAdmission {
        fn new(store: Arc<FedStore>, delay: Duration) -> Self {
            Self {
                inner: LedgerAdmission::new(store, 64, u64::MAX, EffectRegistry::new()),
                delay,
            }
        }
    }

    impl EffectAdmission for DelayedLedgerAdmission {
        fn effect_registry(&self) -> Arc<EffectRegistry> {
            self.inner.effect_registry()
        }

        /// Production's never-dispatched record, so a released call that
        /// committed late is settled as it is in production.
        fn not_dispatched_audited(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            audit: &[AuditEvent],
        ) -> Result<(), String> {
            self.inner.not_dispatched_audited(peer_fp, call, audit)
        }

        fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
            self.inner.admit(peer_fp, call)
        }

        fn admit_ledgered(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            reservation_bytes: u64,
            try_acquire: &mut dyn FnMut() -> bool,
        ) -> Result<TypedAdmissionResult, String> {
            let result = self
                .inner
                .admit_ledgered(peer_fp, call, reservation_bytes, try_acquire);
            std::thread::sleep(self.delay);
            result
        }

        fn abandon_admitted(&self, peer_fp: &str, effect: &EffectRef) -> bool {
            self.inner.abandon_admitted(peer_fp, effect)
        }

        fn settle(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            outcome_kind: &str,
            body: &[u8],
            binary: bool,
        ) -> Result<(), String> {
            self.inner.settle(peer_fp, call, outcome_kind, body, binary)
        }
    }

    struct ParkBeforeLedgerAdmission {
        inner: Arc<dyn EffectAdmission>,
        parked: std::sync::mpsc::Sender<()>,
        release: StdMutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ParkBeforeLedgerAdmission {
        fn new(
            inner: Arc<dyn EffectAdmission>,
        ) -> (
            Self,
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::Sender<()>,
        ) {
            let (parked, parked_rx) = std::sync::mpsc::channel();
            let (release, release_rx) = std::sync::mpsc::channel();
            (
                Self {
                    inner,
                    parked,
                    release: StdMutex::new(release_rx),
                },
                parked_rx,
                release,
            )
        }
    }

    impl EffectAdmission for ParkBeforeLedgerAdmission {
        fn effect_registry(&self) -> Arc<EffectRegistry> {
            self.inner.effect_registry()
        }

        fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
            self.inner.admit(peer_fp, call)
        }

        fn admit_ledgered(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            reservation_bytes: u64,
            try_acquire: &mut dyn FnMut() -> bool,
        ) -> Result<TypedAdmissionResult, String> {
            self.parked
                .send(())
                .expect("test must observe pending ledger admission");
            self.release
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recv_timeout(Duration::from_secs(30))
                .expect("test must release pending ledger admission");
            self.inner
                .admit_ledgered(peer_fp, call, reservation_bytes, try_acquire)
        }

        fn abandon_admitted(&self, peer_fp: &str, effect: &EffectRef) -> bool {
            self.inner.abandon_admitted(peer_fp, effect)
        }

        fn settle(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            outcome_kind: &str,
            body: &[u8],
            binary: bool,
        ) -> Result<(), String> {
            self.inner.settle(peer_fp, call, outcome_kind, body, binary)
        }
    }

    /// Where `SteppedLedgerAdmission` parks the blocking admission thread.
    #[derive(Clone, Copy)]
    enum AdmissionPark {
        /// Before the ledger transaction starts, so the forwarder's precommit
        /// state is still `Classifying` while parked.
        BeforeTransaction,
        /// After the ledger transaction has committed the admitted row and
        /// released the store connection, but before the result reaches the
        /// forwarder, so the precommit state is still `Acquired` while parked.
        /// Parking inside the transaction instead would deadlock the test: the
        /// forwarder's `fed_deadline` refusal appends an audit row, which waits
        /// for the store connection the parked transaction holds.
        AfterCommit,
    }

    /// Ledger admission that parks at one chosen point and reports each later
    /// step on its own channel, so a test can order the forwarder's deadline
    /// against the admission transaction without sleeping.
    struct SteppedLedgerAdmission {
        inner: LedgerAdmission,
        park: AdmissionPark,
        parked: std::sync::mpsc::Sender<()>,
        release: StdMutex<std::sync::mpsc::Receiver<()>>,
        /// Carries `committed` from the inner admission result.
        returned: std::sync::mpsc::Sender<bool>,
        abandoned: std::sync::mpsc::Sender<()>,
    }

    struct SteppedLedgerAdmissionHandles {
        parked: std::sync::mpsc::Receiver<()>,
        release: std::sync::mpsc::Sender<()>,
        returned: std::sync::mpsc::Receiver<bool>,
        abandoned: std::sync::mpsc::Receiver<()>,
    }

    impl SteppedLedgerAdmission {
        fn new(store: Arc<FedStore>, park: AdmissionPark) -> (Self, SteppedLedgerAdmissionHandles) {
            let (parked, parked_rx) = std::sync::mpsc::channel();
            let (release, release_rx) = std::sync::mpsc::channel();
            let (returned, returned_rx) = std::sync::mpsc::channel();
            let (abandoned, abandoned_rx) = std::sync::mpsc::channel();
            (
                Self {
                    inner: LedgerAdmission::new(store, 64, u64::MAX, EffectRegistry::new()),
                    park,
                    parked,
                    release: StdMutex::new(release_rx),
                    returned,
                    abandoned,
                },
                SteppedLedgerAdmissionHandles {
                    parked: parked_rx,
                    release,
                    returned: returned_rx,
                    abandoned: abandoned_rx,
                },
            )
        }

        fn park_here(&self) {
            self.parked
                .send(())
                .expect("test must observe the parked ledger admission");
            self.release
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recv_timeout(Duration::from_secs(30))
                .expect("test must release the parked ledger admission");
        }
    }

    impl EffectAdmission for SteppedLedgerAdmission {
        fn effect_registry(&self) -> Arc<EffectRegistry> {
            self.inner.effect_registry()
        }

        fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
            self.inner.admit(peer_fp, call)
        }

        fn admit_ledgered(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            reservation_bytes: u64,
            try_acquire: &mut dyn FnMut() -> bool,
        ) -> Result<TypedAdmissionResult, String> {
            if matches!(self.park, AdmissionPark::BeforeTransaction) {
                self.park_here();
            }
            let result = self
                .inner
                .admit_ledgered(peer_fp, call, reservation_bytes, try_acquire);
            if matches!(self.park, AdmissionPark::AfterCommit) {
                self.park_here();
            }
            let committed = result.as_ref().is_ok_and(|result| result.committed);
            let _ = self.returned.send(committed);
            result
        }

        fn abandon_admitted(&self, peer_fp: &str, effect: &EffectRef) -> bool {
            let queued = self.inner.abandon_admitted(peer_fp, effect);
            let _ = self.abandoned.send(());
            queued
        }

        /// A committed row that lost its call is recorded as never
        /// dispatched instead of being queued as an orphan; the same signal
        /// tells the test the admission thread has dealt with it.
        fn not_dispatched_audited(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            audit: &[AuditEvent],
        ) -> Result<(), String> {
            let result = self.inner.not_dispatched_audited(peer_fp, call, audit);
            let _ = self.abandoned.send(());
            result
        }

        fn settle(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            outcome_kind: &str,
            body: &[u8],
            binary: bool,
        ) -> Result<(), String> {
            self.inner.settle(peer_fp, call, outcome_kind, body, binary)
        }
    }

    struct ParkSecondPureAdmit {
        inner: Arc<dyn EffectAdmission>,
        calls: AtomicUsize,
        parked: std::sync::mpsc::Sender<()>,
        release: StdMutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ParkSecondPureAdmit {
        fn new(
            inner: Arc<dyn EffectAdmission>,
        ) -> (
            Self,
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::Sender<()>,
        ) {
            let (parked, parked_rx) = std::sync::mpsc::channel();
            let (release, release_rx) = std::sync::mpsc::channel();
            (
                Self {
                    inner,
                    calls: AtomicUsize::new(0),
                    parked,
                    release: StdMutex::new(release_rx),
                },
                parked_rx,
                release,
            )
        }
    }

    impl EffectAdmission for ParkSecondPureAdmit {
        fn effect_registry(&self) -> Arc<EffectRegistry> {
            self.inner.effect_registry()
        }

        fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
            let decision = self.inner.admit(peer_fp, call);
            if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
                self.parked.send(()).expect("test must observe stale Admit");
                self.release
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .recv_timeout(Duration::from_secs(30))
                    .expect("test must release stale Admit");
            }
            decision
        }

        fn admit_ledgered(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            reservation_bytes: u64,
            try_acquire: &mut dyn FnMut() -> bool,
        ) -> Result<TypedAdmissionResult, String> {
            self.inner
                .admit_ledgered(peer_fp, call, reservation_bytes, try_acquire)
        }

        fn abandon_admitted(&self, peer_fp: &str, effect: &EffectRef) -> bool {
            self.inner.abandon_admitted(peer_fp, effect)
        }

        fn settle(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            outcome_kind: &str,
            body: &[u8],
            binary: bool,
        ) -> Result<(), String> {
            self.inner.settle(peer_fp, call, outcome_kind, body, binary)
        }
    }

    struct RefusingAdmission;

    impl EffectAdmission for RefusingAdmission {
        fn effect_registry(&self) -> Arc<EffectRegistry> {
            EffectRegistry::new()
        }

        fn admit(&self, _peer_fp: &str, _call: &CallMeta) -> AdmissionDecision {
            AdmissionDecision::Refuse {
                code: "fed_internal",
                message: "sqlite failed at /private/ledger.db".to_string(),
            }
        }

        fn settle(
            &self,
            _peer_fp: &str,
            _call: &CallMeta,
            _outcome_kind: &str,
            _body: &[u8],
            _binary: bool,
        ) -> Result<(), String> {
            unreachable!("a refused call cannot settle")
        }
    }

    fn store_descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn audit_decisions(dir: &std::path::Path, effect: &EffectRef) -> Vec<String> {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT decision FROM fed_audit
                 WHERE incarnation = ?1 AND seq = ?2
                 ORDER BY row_id ASC",
            )
            .unwrap();
        statement
            .query_map(
                rusqlite::params![effect.incarnation.as_str(), effect.seq as i64],
                |row| row.get(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    fn audit_records(
        dir: &std::path::Path,
        effect: &EffectRef,
    ) -> Vec<(String, Option<String>, Option<i64>)> {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT decision, outcome, duration_ms FROM fed_audit
                 WHERE incarnation = ?1 AND seq = ?2
                 ORDER BY row_id ASC",
            )
            .unwrap();
        statement
            .query_map(
                rusqlite::params![effect.incarnation.as_str(), effect.seq as i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    fn audit_details(dir: &std::path::Path, effect: &EffectRef) -> Vec<Option<String>> {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT detail FROM fed_audit
                 WHERE incarnation = ?1 AND seq = ?2
                 ORDER BY row_id ASC",
            )
            .unwrap();
        statement
            .query_map(
                rusqlite::params![effect.incarnation.as_str(), effect.seq as i64],
                |row| row.get(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    /// Drop the test's handle on the store, then remove its directory once no
    /// task still holds the store. A session's audit queue task keeps its own
    /// handle until it sees that its forwarder is gone, and Windows refuses to
    /// delete a database file that is still open.
    async fn remove_store_dir(store: Arc<FedStore>, dir: std::path::PathBuf) {
        let closed = Arc::downgrade(&store);
        drop(store);
        remove_closed_store_dir(closed, dir).await;
    }

    /// [`remove_store_dir`] for a test whose store handle moved into the
    /// forwarder: waits on a weak handle taken when the store was opened.
    async fn remove_closed_store_dir(closed: std::sync::Weak<FedStore>, dir: std::path::PathBuf) {
        let started = std::time::Instant::now();
        while closed.strong_count() > 0 {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "a task kept the store open"
            );
            tokio::task::yield_now().await;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn temp_store(tag: &str) -> (Arc<FedStore>, std::path::PathBuf) {
        temp_store_at(
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
    }

    fn temp_store_at(tag: &str, nanos: u128) -> (Arc<FedStore>, std::path::PathBuf) {
        // Wall-clock readings can repeat across tests that share a tag. The
        // process-wide sequence keeps their stores and lease files independent.
        static NEXT_TEMP_STORE: AtomicUsize = AtomicUsize::new(0);
        let sequence = NEXT_TEMP_STORE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fed-fwd-{tag}-{}-{nanos}-{sequence}",
            std::process::id(),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        (
            Arc::new(FedStore::open(&store_descriptor(&dir)).unwrap()),
            dir,
        )
    }

    #[test]
    fn temp_store_same_tag_and_timestamp_open_independent_stores() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (first, first_dir) = temp_store_at("same-instant", nanos);
        let (second, second_dir) = temp_store_at("same-instant", nanos);
        assert_ne!(first_dir, second_dir);
        drop(first);
        drop(second);
        std::fs::remove_dir_all(first_dir).unwrap();
        std::fs::remove_dir_all(second_dir).unwrap();
    }

    // `StoreError::Lease` is a public variant, so match it structurally rather
    // than on a debug string: a formatting change would silently turn the retry
    // below into an immediate panic, and the failure it guards is rare enough
    // that nobody would connect the two. `cortexkit-store` matches this variant
    // the same way in its own second-live-writer test.
    fn is_held_store_lease(error: &cortexkit_store::StoreError) -> bool {
        matches!(error, cortexkit_store::StoreError::Lease(_))
    }

    /// Reopen only after detached forwarder work releases the store lease.
    ///
    /// `on_call` spawns its ledgered continuation, so dropping the test's
    /// `Arc<FedStore>` does not guarantee that SQLite's process-local lease is
    /// free. A held lease is transient here; every other open error fails at once.
    async fn reopen_after_blocking_work(dir: &std::path::Path, lease_wait: Duration) -> FedStore {
        const RETRY_INTERVAL: Duration = Duration::from_millis(5);

        let descriptor = store_descriptor(dir);
        let deadline = Instant::now() + lease_wait;
        loop {
            match FedStore::open(&descriptor) {
                Ok(store) => return store,
                Err(error) if is_held_store_lease(&error) && Instant::now() < deadline => {
                    tokio::time::sleep(RETRY_INTERVAL).await;
                }
                Err(error) if is_held_store_lease(&error) => {
                    panic!(
                        "store lease was still held after {}ms; detached blocking work did not finish",
                        lease_wait.as_millis()
                    );
                }
                Err(error) => {
                    panic!("store reopen failed for an error other than a transient held lease: {error}");
                }
            }
        }
    }

    #[tokio::test]
    async fn reopen_after_blocking_work_fails_loudly_when_the_lease_remains_held() {
        let (store, dir) = temp_store("reopen-lease-timeout");
        let retry = tokio::spawn({
            let dir = dir.clone();
            async move { reopen_after_blocking_work(&dir, Duration::from_millis(500)).await }
        });

        let error = match retry.await {
            Ok(_) => panic!("reopen must time out while the original store is alive"),
            Err(error) => error,
        };
        assert!(error.is_panic());
        let panic = error.into_panic();
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("non-string panic payload");
        assert!(
            message.contains("store lease was still held after 500ms"),
            "timeout must explain why reopening could not continue: {message}"
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn profile_with_verified_expose(entries: &str, _verified: bool) -> Profile {
        let own = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let peer_hex = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public()
            .to_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{"test": {{"expose": [ {entries} ]}}}},
              "peers": [
                {{ "name": "p", "public_key_hex": "{peer_hex}",
                   "expose_profile": "test",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#
        );
        Profile::parse(&json, own).unwrap()
    }

    fn profile_with_expose(entries: &str) -> Profile {
        profile_with_verified_expose(entries, true)
    }

    fn test_peer() -> Profile {
        profile_with_expose(r#"{ "module": "stub", "tool": "stub_echo" }"#)
    }

    fn test_authority_snapshot() -> DispatchAuthoritySnapshot {
        DispatchAuthoritySnapshot {
            device_class: None,
            effective_verified: true,
            org_grant_exposure: None,
            static_expose: Arc::from([ExposeEntry::Tool {
                module: "stub".into(),
                tool: "stub_echo".into(),
            }]),
            exposure_indeterminate: false,
            session_generation: 1,
            authority_generation: 0,
            capability_generation: 0,
            local_membership_generation: 0,
            exposure_provenance: crate::store::ExposureProvenance::Local,
            exposure_generation: 0,
            unavailable_modules: Default::default(),
            restart_offers: None,
            declared_grants: None,
            device_access_pending: false,
            device_enabled: None,
            grant_lease: None,
        }
    }

    fn tool_catalog(generation: u64, execution_mode: WireExecutionMode) -> LocalCatalog {
        LocalCatalog {
            outbound_projection_revision: None,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            generation,
            modules: vec![LocalModule {
                module_id: "stub".to_string(),
                management_concurrency: fed_core::catalog::WireConcurrency::Serial,
                operation_payload: Default::default(),
                operation_delivery: Default::default(),
                module_version: "1.0.0".to_string(),
                concurrency: None,
                tools: vec![LocalTool {
                    name: "stub_echo".to_string(),
                    description: None,
                    execution_mode,
                    schema: json!({"type": "object"}),
                }],
                management: None,
            }],
        }
        .with_test_registrations()
    }

    fn management_catalog(generation: u64, kind: WireOpKind) -> LocalCatalog {
        LocalCatalog {
            outbound_projection_revision: None,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            generation,
            modules: vec![LocalModule {
                module_id: "quota".to_string(),
                management_concurrency: fed_core::catalog::WireConcurrency::Serial,
                operation_payload: Default::default(),
                operation_delivery: Default::default(),
                module_version: "1.0.0".to_string(),
                concurrency: None,
                tools: Vec::new(),
                management: Some(fed_core::catalog::ManagementSurface {
                    operations: vec![ManagementOp {
                        payload_max_bytes: None,
                        name: "usage.set".to_string(),
                        kind,
                    }],
                    config_schema: json!({"type": "object"}),
                }),
            }],
        }
        .with_test_registrations()
    }

    fn catalog_forwarder<D: LocalDispatch>(
        dispatch: Arc<D>,
        admission: Arc<dyn EffectAdmission>,
        store: Arc<FedStore>,
        max_in_flight: usize,
        effects_v1: bool,
        catalog: LocalCatalog,
    ) -> (
        Forwarder<D>,
        mpsc::Receiver<OutboundCallFrame>,
        Arc<ExecutionBudget>,
        watch::Sender<CatalogWatchValue>,
    ) {
        let (out, incoming) = mpsc::channel(8);
        let execution_budget = ExecutionBudget::new(max_in_flight);
        let initial: CatalogWatchValue = Some(Ok(Arc::new(catalog)));
        let (catalog_tx, catalog_rx) = watch::channel(initial);
        let forwarder = Forwarder::with_execution_budget_and_authority(
            dispatch,
            admission,
            store,
            "fp".to_string(),
            Arc::clone(&execution_budget),
            Duration::from_secs(30),
            effects_v1,
            4096,
            None,
            catalog_rx,
            out,
        );
        (forwarder, incoming, execution_budget, catalog_tx)
    }

    fn call(seq: u64, module: &str, tool: &str) -> InboundCall {
        InboundCall {
            on_behalf_of: None,
            origin: None,
            peer_call_origin_v1: false,
            effect: effect(seq),
            module: module.to_string(),
            surface: CallSurface::Tool,
            mutating: None,
            confirmed_watermark: None,
            peer_mgmt_v1: false,
            authority_snapshot: test_authority_snapshot(),
            deadline_ms: 5_000,
            framed: false,
            body: format!(r#"{{"name":"{tool}","arguments":{{}}}}"#).into_bytes(),
        }
    }

    fn management_call(seq: u64, module: &str, method: &str) -> InboundCall {
        InboundCall {
            on_behalf_of: None,
            origin: None,
            peer_call_origin_v1: false,
            effect: effect(seq),
            module: module.to_string(),
            surface: CallSurface::Management,
            mutating: Some(false),
            confirmed_watermark: None,
            peer_mgmt_v1: true,
            authority_snapshot: test_authority_snapshot(),
            deadline_ms: 5_000,
            framed: false,
            body: format!(r#"{{"method":"{method}","params":{{}}}}"#).into_bytes(),
        }
    }

    fn effects_call(seq: u64, module: &str, tool: &str, mutating: bool) -> InboundCall {
        InboundCall {
            on_behalf_of: None,
            origin: None,
            peer_call_origin_v1: false,
            effect: effect(seq),
            module: module.to_string(),
            surface: CallSurface::Tool,
            mutating: Some(mutating),
            confirmed_watermark: None,
            peer_mgmt_v1: false,
            authority_snapshot: test_authority_snapshot(),
            deadline_ms: 5_000,
            framed: false,
            body: format!(r#"{{"name":"{tool}","arguments":{{}}}}"#).into_bytes(),
        }
    }

    fn forwarder<D: LocalDispatch>(
        dispatch: Arc<D>,
        store: Arc<FedStore>,
        max_in_flight: usize,
    ) -> (Forwarder<D>, mpsc::Receiver<OutboundCallFrame>) {
        let (tx, rx) = mpsc::channel(64);
        (
            Forwarder::new(
                dispatch,
                Arc::new(RingAdmission::new()),
                store,
                "fp".to_string(),
                max_in_flight,
                Duration::from_secs(30),
                false,
                u64::MAX,
                tx,
            ),
            rx,
        )
    }

    fn pure_forwarder_with_admission<D: LocalDispatch>(
        dispatch: Arc<D>,
        admission: Arc<dyn EffectAdmission>,
        store: Arc<FedStore>,
        effects_v1: bool,
    ) -> (Arc<Forwarder<D>>, mpsc::Receiver<OutboundCallFrame>) {
        let (tx, rx) = mpsc::channel(64);
        (
            Arc::new(Forwarder::new(
                dispatch,
                admission,
                store,
                "fp".to_string(),
                4,
                Duration::from_secs(30),
                effects_v1,
                u64::MAX,
                tx,
            )),
            rx,
        )
    }

    fn session_pure_forwarder<D: LocalDispatch>(
        dispatch: Arc<D>,
        effect_registry: Arc<EffectRegistry>,
        store: Arc<FedStore>,
        execution_budget: Arc<ExecutionBudget>,
    ) -> (Forwarder<D>, mpsc::Receiver<OutboundCallFrame>) {
        let (tx, rx) = mpsc::channel(8);
        (
            Forwarder::with_execution_budget(
                dispatch,
                Arc::new(RingAdmission::with_tracker(effect_registry)),
                store,
                "fp".to_string(),
                execution_budget,
                Duration::from_secs(30),
                false,
                u64::MAX,
                tx,
            ),
            rx,
        )
    }

    fn park_pure_terminal(
        store: &FedStore,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (parked, parked_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::AfterTerminalBeforeSettle, move || {
                parked.send(()).expect("test must observe terminal handoff");
                release_rx
                    .recv_timeout(Duration::from_secs(30))
                    .expect("test must release terminal handoff");
            });
        (parked_rx, release)
    }

    async fn wait_for_test_signal(signal: std::sync::mpsc::Receiver<()>, message: &'static str) {
        tokio::task::spawn_blocking(move || signal.recv_timeout(Duration::from_secs(30)))
            .await
            .expect("test signal waiter must not panic")
            .expect(message);
    }

    fn pure_call(seq: u64, effects_v1: bool) -> InboundCall {
        if effects_v1 {
            effects_call(seq, "stub", "stub_echo", false)
        } else {
            call(seq, "stub", "stub_echo")
        }
    }

    fn ledger_forwarder<D: LocalDispatch>(
        dispatch: Arc<D>,
        store: Arc<FedStore>,
        max_in_flight: usize,
        max_rows: u64,
        max_bytes: u64,
        ledger_dispatch_max: Duration,
    ) -> (Forwarder<D>, mpsc::Receiver<OutboundCallFrame>) {
        ledger_forwarder_with_cap(
            dispatch,
            store,
            max_in_flight,
            max_rows,
            max_bytes,
            ledger_dispatch_max,
            4096,
        )
    }

    /// How long a test waits for something the forwarder should do promptly,
    /// such as queueing a frame or entering a dispatch. It exists only to turn
    /// a hang into a failure that names the awaited event: when a broken guard
    /// withholds the event (a ledgered terminal is never sent if the ledger
    /// cannot record its outcome), the waiting test fails by name instead of
    /// stalling the whole run. It is generous for a loaded machine, and no
    /// test asserts how long a wait actually took. Keep it in seconds, not
    /// minutes: a mutation replay can hit it once per test that waits.
    const TEST_EVENT_DEADLINE: Duration = Duration::from_secs(30);

    /// The next frame the forwarder queues for the wire. If none arrives
    /// within `TEST_EVENT_DEADLINE`, panics with "timed out waiting for
    /// {awaited}". The panic ends the test's runtime. Dropping the runtime
    /// cancels every async task the forwarder spawned on it, and waits for its
    /// blocking ledger writes, which are short and finish by themselves. So
    /// nothing the test started outlives the failure.
    async fn recv_frame(
        rx: &mut mpsc::Receiver<OutboundCallFrame>,
        awaited: &str,
    ) -> OutboundCallFrame {
        match tokio::time::timeout(TEST_EVENT_DEADLINE, rx.recv()).await {
            Ok(Some(frame)) => frame,
            Ok(None) => panic!("the outbound frame channel closed while waiting for {awaited}"),
            Err(_) => panic!("timed out waiting for {awaited}"),
        }
    }

    /// Wait for the dispatch task to finish settling, on a real clock.
    ///
    /// `in_flight` is decremented by a spawned task, so a caller that has just
    /// proven no terminal arrived has proven nothing about whether that task has
    /// run. Borrowing the negative assertion's window as the settle deadline
    /// couples two unrelated durations and fails whenever the machine is busy
    /// enough to delay the task past it.
    async fn wait_for_in_flight_drain<D: LocalDispatch>(forwarder: &Forwarder<D>) {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if forwarder.in_flight() == 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the dispatch task must settle and release its in-flight slot");
    }

    /// Wait until `dispatch` has entered its first call, so a following
    /// cancel or shutdown is known to meet an in-flight dispatch rather than
    /// one that has not started yet.
    async fn wait_for_dispatch_entry(dispatch: &FakeDispatch) {
        tokio::time::timeout(TEST_EVENT_DEADLINE, async {
            while dispatch.calls.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("timed out waiting for the dispatch to start");
    }

    async fn wait_for_live_reservation(store: &FedStore, effect: &EffectRef) {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if matches!(
                    store.ledger_lookup("fp", effect).unwrap(),
                    LedgerAnswer::NotFound {
                        ledger_complete: false
                    }
                ) && store.ledger_usage("fp").unwrap().reserved_bytes > 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("admission must commit a live reservation");
    }

    /// Wait until a committed row whose call was released before its
    /// dispatch task took the row over (promotion) is recorded as never
    /// dispatched, and check that it took no orphan release and kept no
    /// reservation.
    async fn wait_for_not_dispatched(store: &FedStore, effect: &EffectRef) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while store.ledger_lookup("fp", effect).unwrap() != LedgerAnswer::NotDispatched {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("a committed row released before promotion must be recorded never dispatched");
        assert_eq!(store.queued_orphan_releases("fp"), 0);
        assert_eq!(store.ledger_usage("fp").unwrap().reserved_bytes, 0);
    }

    fn ledger_forwarder_with_cap<D: LocalDispatch>(
        dispatch: Arc<D>,
        store: Arc<FedStore>,
        max_in_flight: usize,
        max_rows: u64,
        max_bytes: u64,
        ledger_dispatch_max: Duration,
        peer_max_body_bytes: u64,
    ) -> (Forwarder<D>, mpsc::Receiver<OutboundCallFrame>) {
        let (tx, rx) = mpsc::channel(64);
        (
            Forwarder::new(
                dispatch,
                Arc::new(crate::ledger::LedgerAdmission::new(
                    store.clone(),
                    max_rows,
                    max_bytes,
                    EffectRegistry::new(),
                )),
                store,
                "fp".to_string(),
                max_in_flight,
                ledger_dispatch_max,
                true,
                peer_max_body_bytes,
                tx,
            ),
            rx,
        )
    }

    fn error_code(frame: &OutboundCallFrame) -> String {
        assert_eq!(frame.kind, "error");
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn consumed_unary_is_refused_not_exposed_before_dispatch() {
        let (store, dir) = temp_store("consumed-harness");
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (forwarder, mut output) = forwarder(Arc::clone(&dispatch), store, 8);
        let profile = test_peer();
        forwarder
            .on_call(
                &profile.peers[0],
                management_call(1, "claustrum", "credential.public_key"),
            )
            .await;
        assert_eq!(
            error_code(&recv_frame(&mut output, "consumed-service refusal").await),
            "fed_not_exposed"
        );
        assert!(dispatch.observed().is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    fn error_message(frame: &OutboundCallFrame) -> String {
        assert_eq!(frame.kind, "error");
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["message"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn assert_ledgered_dispatch_failure_is_ambiguous(tag: &str, outcome: DispatchOutcome) {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(outcome));
        let (store, dir) = temp_store(tag);
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(&rx.recv().await.unwrap()),
            FED_DISPATCH_AMBIGUOUS
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            },
            "federation-layer dispatch failures must not write a terminal outcome"
        );
        assert_eq!(audit_decisions(&dir, &effect(1)), vec!["allowed"]);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Intact
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ring_admission_membership_matches_fifo_model_after_eviction() {
        let admission = RingAdmission::new();
        let mut reference = VecDeque::with_capacity(SETTLED_RING);
        let total = SETTLED_RING + 32;

        for seq in 0..total {
            let current = effect(seq as u64);
            admission.settle_pure(&current);
            if reference.len() == SETTLED_RING {
                reference.pop_front();
            }
            reference.push_back(current.clone());

            assert!(admission.pure_is_settled(&current));
            let state = admission
                .effect_registry
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(state.settled, reference);
            assert_eq!(state.settled_members.len(), state.settled.len());
        }

        for seq in 0..total {
            let candidate = effect(seq as u64);
            assert_eq!(
                admission.pure_is_settled(&candidate),
                reference.contains(&candidate),
                "membership diverged for effect sequence {seq}"
            );
        }

        assert_eq!(
            admission.admit(
                "fp",
                &CallMeta {
                    on_behalf_of: None,
                    effect: effect(0),
                    mutating: Some(false),
                    confirmed_watermark: None,
                },
            ),
            AdmissionDecision::Admit,
            "the oldest evicted effect must become admissible again"
        );
        assert!(matches!(
            admission.admit(
                "fp",
                &CallMeta {
                    on_behalf_of: None,
                    effect: effect((total - 1) as u64),
                    mutating: Some(false),
                    confirmed_watermark: None,
                },
            ),
            AdmissionDecision::Refuse {
                code: "fed_duplicate_effect",
                ..
            }
        ));
    }

    #[test]
    fn ring_admission_duplicate_settle_does_not_double_insert() {
        let admission = RingAdmission::new();
        let settled = effect(7);
        admission.settle_pure(&settled);
        let before = {
            let state = admission
                .effect_registry
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (state.settled.clone(), state.settled_members.clone())
        };

        admission.settle_pure(&settled);

        let state = admission
            .effect_registry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(state.settled, before.0);
        assert_eq!(state.settled_members, before.1);
        assert_eq!(state.settled_members.len(), state.settled.len());
    }

    #[tokio::test]
    async fn winning_replacement_refuses_effect_settled_on_loser_session() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("pure-replacement-settled");
        let effect_registry = EffectRegistry::new();
        let budget = ExecutionBudget::new(2);
        let (loser, mut loser_rx) = session_pure_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&effect_registry),
            Arc::clone(&store),
            Arc::clone(&budget),
        );
        let (winner, mut winner_rx) = session_pure_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&effect_registry),
            Arc::clone(&store),
            Arc::clone(&budget),
        );

        let initiator = DeviceKeypair::generate().unwrap().public();
        let loser_candidate = SessionCandidate {
            connection_attempt_id_hex: Some("0000000000000000000000000000000b".to_string()),
            initiator_pubkey: initiator,
        };
        let winner_candidate = SessionCandidate {
            connection_attempt_id_hex: Some("0000000000000000000000000000000a".to_string()),
            initiator_pubkey: initiator,
        };
        assert_eq!(
            choose_session_winner(&loser_candidate, &winner_candidate).unwrap(),
            SessionWinner::Second
        );

        loser.on_call(peer, pure_call(1, false)).await;
        assert_eq!(loser_rx.recv().await.unwrap().kind, "response");
        winner.on_call(peer, pure_call(1, false)).await;
        assert_eq!(
            error_code(&winner_rx.recv().await.expect("replacement refusal")),
            "fed_duplicate_effect"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn winning_replacement_refuses_effect_while_loser_cleanup_is_alive() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(ShutdownGatedDispatch::new());
        let (store, dir) = temp_store("pure-replacement-in-flight");
        let effect_registry = EffectRegistry::new();
        let budget = ExecutionBudget::new(2);
        let (loser, mut loser_rx) = session_pure_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&effect_registry),
            Arc::clone(&store),
            Arc::clone(&budget),
        );
        let (winner, mut winner_rx) = session_pure_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&effect_registry),
            Arc::clone(&store),
            Arc::clone(&budget),
        );

        loser.on_call(peer, pure_call(1, false)).await;
        dispatch.wait_call_entered().await;
        loser.shutdown();
        dispatch.wait_cancel_entered().await;

        winner.on_call(peer, pure_call(1, false)).await;
        let refusal = tokio::time::timeout(Duration::from_secs(30), winner_rx.recv())
            .await
            .expect("duplicate must be refused instead of entering dispatch")
            .expect("in-flight refusal");
        assert_eq!(error_code(&refusal), "fed_duplicate_effect");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);

        dispatch.release_cancel();
        assert_eq!(
            error_code(&loser_rx.recv().await.expect("loser shutdown terminal")),
            "fed_session_closed"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pure_dedup_poison_refuses_fresh_reservation_and_classification() {
        let tracker = EffectRegistry::new();
        let owner = tracker.new_owner();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _state = tracker.state.lock().unwrap();
            panic!("poison pure reservation authority");
        }))
        .is_err());
        let call = CallMeta::from(&call(1, "demo", "run"));
        let decision = RingAdmission::with_tracker(Arc::clone(&tracker)).admit("peer", &call);
        assert!(matches!(
            decision,
            AdmissionDecision::Refuse {
                code: "fed_dispatch_ambiguous",
                ..
            }
        ));
        assert!(tracker
            .reserve(&call.effect, owner, CancellationToken::new())
            .is_none());
    }

    #[test]
    fn precommit_poison_cannot_transfer_admitted_slot() {
        let phase = PrecommitState::new();
        let budget = ExecutionBudget::new(1);
        let drain = ServingDrain::new();
        assert!(phase.acquire(AdmissionSlot {
            permit: budget.try_acquire().unwrap(),
            ledgered: Some(drain.hold_ledgered()),
        }));
        assert!(matches!(phase.commit(), Ok(PrecommitCommit::Owned)));
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = phase.phase.lock().unwrap();
            panic!("poison precommit phase");
        }))
        .is_err());
        assert!(phase.transfer().is_none());
        drop(phase);
        assert_eq!(budget.available_permits(), 1);
        assert_eq!(drain.ledgered_in_flight(), 0);
    }

    #[test]
    fn stale_reservation_release_cannot_remove_newer_owner() {
        let tracker = EffectRegistry::new();
        let old_owner = tracker.new_owner();
        let new_owner = tracker.new_owner();
        let old_cancel = CancellationToken::new();
        let old = tracker
            .reserve(&effect(1), old_owner, old_cancel)
            .expect("old session reserves the effect");
        let stale_cleanup = old.clone();
        assert!(tracker.release_ambiguous(&old));

        let new_cancel = CancellationToken::new();
        let new = tracker
            .reserve(&effect(1), new_owner, new_cancel.clone())
            .expect("new session reserves the released effect");
        assert!(tracker.cancellation(&effect(1), old_owner).is_none());
        assert!(tracker.cancellation(&effect(1), new_owner).is_some());
        assert!(!tracker.release_ambiguous(&stale_cleanup));
        assert!(tracker.contains(&effect(1)));
        assert!(!new_cancel.is_cancelled());
        assert!(tracker.release_ambiguous(&new));
    }

    #[test]
    fn pure_reservation_to_ring_handoff_never_exposes_an_unowned_gap() {
        let tracker = EffectRegistry::new();
        let effect = effect(1);
        let original = tracker
            .reserve(&effect, tracker.new_owner(), CancellationToken::new())
            .expect("original reservation");
        let start = Arc::new(Barrier::new(2));
        let stop = Arc::new(AtomicBool::new(false));
        let observed_gap = Arc::new(AtomicBool::new(false));
        let contender = {
            let tracker = Arc::clone(&tracker);
            let effect = effect.clone();
            let start = Arc::clone(&start);
            let stop = Arc::clone(&stop);
            let observed_gap = Arc::clone(&observed_gap);
            std::thread::spawn(move || {
                let owner = tracker.new_owner();
                start.wait();
                while !stop.load(Ordering::SeqCst) {
                    if tracker
                        .reserve(&effect, owner, CancellationToken::new())
                        .is_some()
                    {
                        observed_gap.store(true, Ordering::SeqCst);
                        break;
                    }
                    std::thread::yield_now();
                }
            })
        };

        start.wait();
        assert!(tracker.settle_and_release(&original));
        stop.store(true, Ordering::SeqCst);
        contender.join().unwrap();
        assert!(!observed_gap.load(Ordering::SeqCst));
        assert!(tracker.is_settled(&effect));
    }

    #[tokio::test]
    async fn ledgered_response_audits_settled() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"result".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-audit-response");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the admitted call's recorded terminal")
                .await
                .kind,
            "response"
        );
        // The terminal is delivered only after the blocking unit completes its
        // allowed audit, ledger settlement, and settled audit.
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: b"result".to_vec(),
            }
        );
        assert_eq!(
            audit_decisions(&dir, &effect(1)),
            vec!["allowed", "settled"]
        );
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Intact
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn mixed_pure_and_ledgered_audits_keep_chain_intact() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"result".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("mixed-audit-chain");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", false))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the pure call's terminal").await.kind,
            "response"
        );
        fwd.on_call(peer, effects_call(2, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the admitted call's recorded terminal")
                .await
                .kind,
            "response"
        );

        store.flush_read_summaries().await;
        assert!(audit_decisions(&dir, &effect(1)).is_empty());
        assert_eq!(
            audit_decisions(
                &dir,
                &EffectRef {
                    incarnation: String::new(),
                    seq: 0
                }
            ),
            vec!["read_summary"]
        );
        assert_eq!(
            audit_decisions(&dir, &effect(2)),
            vec!["allowed", "settled"]
        );
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Intact
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn ledgered_module_error_records_code_and_message_and_relays_verbatim() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let module_error = br#"{"code":"ledger_tool_failed","message":"private detail"}"#;
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.to_vec(),
        )));
        let (store, dir) = temp_store("ledger-module-error");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let frame = recv_frame(&mut rx, "the admitted call's recorded terminal").await;
        assert_eq!(frame.kind, "error");
        assert_eq!(frame.body, module_error);
        assert_eq!(
            audit_details(&dir, &effect(1)),
            vec![None, Some("ledger_tool_failed: private detail".to_string())]
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "error".to_string(),
                body: module_error.to_vec(),
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn module_error_without_message_keeps_code_only_audit_detail() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let module_error = br#"{"code":"ledger_tool_failed"}"#;
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.to_vec(),
        )));
        let (store, dir) = temp_store("module-error-code-only");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx.recv().await.expect("module error must get a terminal");
        assert_eq!(frame.kind, "error");
        assert_eq!(frame.body, module_error);
        assert_eq!(
            audit_details(&dir, &effect(1)),
            vec![Some("ledger_tool_failed".to_string())]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pure_success_writes_a_summary_only_when_flushed() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"result".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("allow");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
        let commits_before = store.durable_transaction_commit_count();

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.kind, "response");
        assert_eq!(frame.body, b"result");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);

        assert!(audit_records(&dir, &effect(1)).is_empty());
        store.flush_read_summaries().await;
        assert_eq!(store.durable_transaction_commit_count() - commits_before, 1);
        let records = audit_records(
            &dir,
            &EffectRef {
                incarnation: String::new(),
                seq: 0,
            },
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, "read_summary");
        assert_eq!(records[0].1.as_deref(), Some("response"));
        assert!(records[0].2.is_none());
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Intact
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pure_dispatch_task_panic_sends_ambiguous_terminal_and_releases_permit() {
        for effects_v1 in [false, true] {
            let profile = test_peer();
            let peer = &profile.peers[0];
            let dispatch = Arc::new(FakeDispatch::panics());
            let admission = Arc::new(RingAdmission::new());
            let (store, dir) = temp_store("pure-dispatch-panic");
            let (fwd, mut rx) = pure_forwarder_with_admission(
                Arc::clone(&dispatch),
                admission.clone(),
                Arc::clone(&store),
                effects_v1,
            );
            let permits_before = fwd.execution_budget.available_permits();
            let mut inbound = pure_call(1, effects_v1);
            inbound.deadline_ms = 300_000;

            fwd.on_call(peer, inbound).await;
            let frame = recv_frame(
                &mut rx,
                "the fed_dispatch_ambiguous terminal of the panicked pure dispatch",
            )
            .await;
            assert_eq!(frame.effect, effect(1));
            assert_eq!(frame.kind, "error");
            assert_eq!(error_code(&frame), FED_DISPATCH_AMBIGUOUS);
            assert_eq!(error_message(&frame), "local dispatch outcome is unknown");
            assert_eq!(
                frame.body,
                OutboundCallFrame::error(
                    &effect(1),
                    FED_DISPATCH_AMBIGUOUS,
                    "local dispatch outcome is unknown",
                )
                .body
            );
            assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
            assert_eq!(fwd.in_flight(), 0);
            assert_eq!(fwd.execution_budget.available_permits(), permits_before);
            assert!(!admission.pure_is_settled(&effect(1)));
            assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
            assert_eq!(store.ledger_meta_get("fp", INC).unwrap(), None);

            let records = audit_records(&dir, &effect(1));
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].0, "allowed");
            assert_eq!(records[0].1.as_deref(), Some(FED_DISPATCH_AMBIGUOUS));
            assert!(records[0].2.is_some());
            assert_eq!(audit_details(&dir, &effect(1)), vec![None]);
            assert_eq!(
                store.verify_audit_chain().unwrap(),
                crate::store::AuditChainState::Intact
            );
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[tokio::test]
    async fn a_read_finishing_after_drain_flushes_its_partial_bucket() {
        let profile = test_peer();
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"read".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("drain-pure-summary");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(30),
        );
        let mut inbound = effects_call(1, "stub", "stub_echo", false);
        inbound.deadline_ms = 30_000;
        fwd.on_call(&profile.peers[0], inbound).await;
        dispatch.wait_call_entered().await;
        drain.begin_draining();
        store.flush_read_summaries().await;
        dispatch.release_call();
        assert_eq!(
            recv_frame(&mut rx, "the late pure response").await.kind,
            "response"
        );
        assert_eq!(
            audit_decisions(
                &dir,
                &EffectRef {
                    incarnation: String::new(),
                    seq: 0
                }
            ),
            vec!["read_summary"]
        );
        assert!(audit_decisions(&dir, &effect(1)).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pure_audit_batch_failure_is_fail_open() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"result".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("pure-audit-fail-open");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
        store.fault_hooks().arm(FaultPoint::BeforeAuditBatchCommit);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("audit failure must not suppress the terminal frame")
            .expect("forwarder output remains open");
        assert_eq!(frame.kind, "response");
        assert_eq!(frame.body, b"result");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Empty
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn mutating_call_without_effects_v1_is_refused_without_state_or_dispatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let admission = Arc::new(RingAdmission::new());
        let (store, dir) = temp_store("ungated-mutating");
        let (tx, mut rx) = mpsc::channel(1);
        let fwd = Forwarder::new(
            Arc::clone(&dispatch),
            admission.clone(),
            Arc::clone(&store),
            "fp".to_string(),
            4,
            Duration::from_secs(1),
            false,
            u64::MAX,
            tx,
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let refusal = rx.recv().await.unwrap();
        assert_eq!(error_code(&refusal), "fed_bad_call");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert!(admission
            .effect_registry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .settled
            .is_empty());
        assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
        assert_eq!(store.ledger_meta_get("fp", INC).unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A session without effects-v1 can carry an effect id the serving
    /// ledger already answers for (its mutating calls are refused, but the
    /// id itself is the peer's choice). Running it would leave the ledger's
    /// answer wrong, so the id is refused without dispatch.
    #[tokio::test]
    async fn legacy_session_refuses_an_effect_id_the_ledger_knows() {
        let profile = test_peer();
        let (store, dir) = temp_store("legacy-ledger-known");
        let registry = EffectRegistry::new();
        let budget = ExecutionBudget::new(4);
        let (ledgered_tx, mut ledgered_rx) = mpsc::channel(4);
        let ledgered = Forwarder::with_execution_budget(
            Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: b"recorded".to_vec(),
                binary: false,
            })),
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                Arc::clone(&registry),
            )),
            Arc::clone(&store),
            "fp".into(),
            Arc::clone(&budget),
            Duration::from_secs(30),
            true,
            4096,
            ledgered_tx,
        );
        ledgered
            .on_call(
                &profile.peers[0],
                effects_call(1, "stub", "stub_echo", true),
            )
            .await;
        assert_eq!(
            recv_frame(&mut ledgered_rx, "ledgered response").await.body,
            b"recorded"
        );

        let legacy_dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ran again".to_vec(),
            binary: false,
        }));
        let (legacy_tx, mut legacy_rx) = mpsc::channel(4);
        let legacy = Forwarder::with_execution_budget(
            Arc::clone(&legacy_dispatch),
            Arc::new(RingAdmission::with_ledger(Arc::clone(&store), registry)),
            Arc::clone(&store),
            "fp".into(),
            budget,
            Duration::from_secs(30),
            false,
            4096,
            legacy_tx,
        );
        legacy
            .on_call(&profile.peers[0], call(1, "stub", "stub_echo"))
            .await;
        assert_eq!(
            error_code(&recv_frame(&mut legacy_rx, "legacy copy").await),
            "fed_duplicate_effect"
        );
        assert_eq!(legacy_dispatch.calls.load(Ordering::SeqCst), 0);
        legacy
            .on_call(&profile.peers[0], call(2, "stub", "stub_echo"))
            .await;
        assert_eq!(
            recv_frame(&mut legacy_rx, "unknown id still runs")
                .await
                .body,
            b"ran again"
        );
        drop_forwarder_test_store(store, dir, (ledgered, legacy)).await;
    }

    #[tokio::test]
    async fn stale_pure_tool_is_refused_without_dispatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("mutability-stale-tool");
        let (forwarder, mut incoming, _budget, catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            Arc::clone(&store),
            4,
            true,
            tool_catalog(1, WireExecutionMode::Pure),
        );

        let _previous = catalog_tx.send_replace(Some(Ok(Arc::new(tool_catalog(
            2,
            WireExecutionMode::Mutating,
        )))));
        forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", false))
            .await;
        assert_eq!(
            error_code(&incoming.recv().await.unwrap()),
            FED_MUTABILITY_STALE
        );

        let _previous = catalog_tx.send_replace(Some(Ok(Arc::new(tool_catalog(
            3,
            WireExecutionMode::Unfenceable,
        )))));
        forwarder
            .on_call(peer, effects_call(2, "stub", "stub_echo", false))
            .await;
        assert_eq!(
            error_code(&incoming.recv().await.unwrap()),
            FED_MUTABILITY_STALE
        );
        assert_eq!(
            dispatch.calls.load(Ordering::SeqCst),
            0,
            "a stale pure declaration must never reach local dispatch"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Before the local catalog is read, or when reading it failed, nothing
    /// says whether a declared-pure operation is really pure. Running it would
    /// skip the ledger for what may be a mutation, so it is refused as not
    /// ready, a refusal the caller may retry because nothing ran.
    #[tokio::test]
    async fn declared_pure_call_without_a_local_catalog_is_refused_without_dispatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("mutability-no-catalog");
        let (forwarder, mut incoming, budget, catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            Arc::clone(&store),
            4,
            true,
            tool_catalog(1, WireExecutionMode::Mutating),
        );
        catalog_tx.send_replace(None);
        forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", false))
            .await;
        assert_eq!(error_code(&incoming.recv().await.unwrap()), FED_NOT_READY);

        catalog_tx.send_replace(Some(Err(crate::runtime::IncompatibleTerminal {
            message: "daemon too old".into(),
        })));
        forwarder
            .on_call(peer, effects_call(2, "stub", "stub_echo", false))
            .await;
        assert_eq!(error_code(&incoming.recv().await.unwrap()), FED_NOT_READY);
        assert_eq!(
            dispatch.calls.load(Ordering::SeqCst),
            0,
            "an unchecked pure declaration must never reach local dispatch"
        );
        assert_eq!(budget.available_permits(), 4);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A read catalog without the module cannot vouch for the operation
    /// either. The module is not running, so the call is refused as an
    /// unavailable target, which proves it never ran.
    #[tokio::test]
    async fn declared_pure_call_for_a_module_missing_from_the_catalog_is_refused_without_dispatch()
    {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("mutability-module-missing");
        let (forwarder, mut incoming, _budget, _catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            Arc::clone(&store),
            4,
            true,
            management_catalog(1, WireOpKind::Query),
        );
        forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", false))
            .await;
        let refused = incoming.recv().await.unwrap();
        assert_eq!(error_code(&refused), "fed_target_unavailable");
        assert_eq!(refused.body, target_unavailable_error_body(None));
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn stale_pure_refusal_skips_ledger_and_execution_permit() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("mutability-stale-admission");
        let admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (forwarder, mut incoming, budget, _catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            0,
            true,
            tool_catalog(1, WireExecutionMode::Mutating),
        );
        let available_before = budget.available_permits();
        let call_effect = effect(1);

        forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", false))
            .await;

        assert_eq!(
            error_code(&incoming.recv().await.unwrap()),
            FED_MUTABILITY_STALE
        );
        assert_eq!(budget.available_permits(), available_before);
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.ledger_lookup("fp", &call_effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            }
        );
        assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
        assert!(!forwarder.effect_registry.contains(&call_effect));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn declared_pure_current_pure_tool_executes_without_ledger() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("mutability-current-pure");
        let admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (forwarder, mut incoming, budget, _catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            1,
            true,
            tool_catalog(1, WireExecutionMode::Pure),
        );
        let call_effect = effect(1);

        forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", false))
            .await;

        assert_eq!(incoming.recv().await.unwrap().kind, "response");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert_eq!(budget.available_permits(), 1);
        assert!(forwarder.effect_registry.is_settled(&call_effect));
        assert_eq!(
            store.ledger_lookup("fp", &call_effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            }
        );
        assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn declared_mutating_current_pure_tool_stays_ledgered() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("mutability-reverse-polarity");
        let admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (forwarder, mut incoming, _budget, _catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            1,
            true,
            tool_catalog(1, WireExecutionMode::Pure),
        );
        let call_effect = effect(1);

        forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;

        assert_eq!(
            recv_frame(&mut incoming, "the admitted call's recorded terminal")
                .await
                .kind,
            "response"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert!(matches!(
            store.ledger_lookup("fp", &call_effect).unwrap(),
            LedgerAnswer::Recorded { kind, .. } if kind == "response"
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unary_watch_is_refused_without_dispatch_and_startup_calls_wait_for_the_catalog() {
        let profile = profile_with_expose(r#"{ "module": "quota", "operation": "usage.set" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("unary-watch");
        let mut catalog = management_catalog(1, WireOpKind::Query);
        catalog.modules[0]
            .operation_delivery
            .insert("usage.set".into(), "watch".into());
        let (forwarder, mut incoming, budget, catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            Arc::clone(&store),
            1,
            false,
            catalog,
        );
        forwarder
            .on_call(
                peer,
                management_call_with_boot_snapshot(peer, 1, "quota", "usage.set"),
            )
            .await;
        let refused = recv_frame(&mut incoming, "unary watch refusal").await;
        assert_eq!(refused.kind, "error", "unary watch must be refused");
        assert_eq!(
            error_code(&refused),
            "fed_not_exposed",
            "unary watch must be refused"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(budget.available_permits(), 1);

        // Before the catalog is read, nothing can confirm the operation is
        // not a mutation, so the call is refused as not ready, without dispatch.
        catalog_tx.send_replace(None);
        forwarder
            .on_call(
                peer,
                management_call_with_boot_snapshot(peer, 2, "quota", "usage.set"),
            )
            .await;
        assert_eq!(
            error_code(&recv_frame(&mut incoming, "startup management refusal").await),
            FED_NOT_READY
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);

        let mut catalog = management_catalog(2, WireOpKind::Query);
        catalog.modules[0]
            .operation_delivery
            .insert("usage.set".into(), "future".into());
        catalog_tx.send_replace(Some(Ok(Arc::new(catalog))));
        forwarder
            .on_call(
                peer,
                management_call_with_boot_snapshot(peer, 3, "quota", "usage.set"),
            )
            .await;
        assert_eq!(
            recv_frame(&mut incoming, "unknown delivery unary response")
                .await
                .kind,
            "response"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        drop(forwarder);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn stale_pure_management_mutation_is_refused_without_dispatch() {
        let profile = profile_with_expose(r#"{ "module": "quota", "operation": "usage.set" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("mutability-stale-management");
        let (forwarder, mut incoming, _budget, _catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            Arc::clone(&store),
            4,
            true,
            management_catalog(1, WireOpKind::Mutate),
        );

        forwarder
            .on_call(
                peer,
                management_call_with_boot_snapshot(peer, 1, "quota", "usage.set"),
            )
            .await;

        assert_eq!(
            error_code(&incoming.recv().await.unwrap()),
            FED_MUTABILITY_STALE
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn legacy_absent_mutability_is_refused_for_current_mutating_tool() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("mutability-stale-legacy");
        let (forwarder, mut incoming, _budget, _catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            Arc::clone(&store),
            4,
            false,
            tool_catalog(1, WireExecutionMode::Mutating),
        );

        forwarder.on_call(peer, call(1, "stub", "stub_echo")).await;

        assert_eq!(
            error_code(&incoming.recv().await.unwrap()),
            FED_MUTABILITY_STALE
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unexposed_pure_tool_writes_refusal_audit_without_dispatch() {
        // The charter's phase-1 refusal acceptance, at the unit boundary:
        // fed_not_exposed AND the dispatch was never touched.
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("refuse");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_hidden")).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_not_exposed");
        assert_eq!(
            dispatch.calls.load(Ordering::SeqCst),
            0,
            "refused call must never touch local dispatch"
        );
        assert_eq!(
            audit_records(&dir, &effect(1)),
            vec![(
                "fed_not_exposed".to_string(),
                Some("fed_not_exposed".to_string()),
                None,
            )]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unverified_management_exposure_is_refused_before_dispatch() {
        let profile = profile_with_verified_expose(
            r#"{ "module": "stub", "operation": "usage.get" }"#,
            false,
        );
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("unverified-management-refuse");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut unverified_call = management_call(1, "stub", "usage.get");
        unverified_call.authority_snapshot.effective_verified = false;
        fwd.on_call(peer, unverified_call).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unverified_peer_with_authored_expose_is_still_refused_before_dispatch() {
        let profile =
            profile_with_verified_expose(r#"{ "module": "stub", "tool": "stub_echo" }"#, false);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("unverified-refuse");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        assert!(peer.exposed_modules(false, &peer.expose, None).is_empty());
        let mut unverified_call = call(1, "stub", "stub_echo");
        unverified_call.authority_snapshot.effective_verified = false;
        fwd.on_call(peer, unverified_call).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unknown_module_is_refused_before_tool_check() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("unknown-module");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "aft", "read")).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_unknown_module");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    async fn assert_pure_terminal_handoff_refuses_duplicate(
        tag: &str,
        effects_v1: bool,
        outcome: DispatchOutcome,
        expected_kind: &str,
        expected_body: &[u8],
    ) {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(outcome));
        let (store, dir) = temp_store(tag);
        let admission: Arc<dyn EffectAdmission> = if effects_v1 {
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                EffectRegistry::new(),
            ))
        } else {
            Arc::new(RingAdmission::new())
        };
        let (forwarder, mut rx) = pure_forwarder_with_admission(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            effects_v1,
        );
        let (terminal_parked, release_terminal) = park_pure_terminal(&store);
        let inbound = pure_call(1, effects_v1);

        forwarder.on_call(peer, inbound.clone()).await;
        wait_for_test_signal(terminal_parked, "original terminal must reach the handoff").await;

        forwarder.on_call(peer, inbound).await;
        let refusal = rx.recv().await.expect("duplicate refusal");
        assert_eq!(error_code(&refusal), "fed_duplicate_effect");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);

        release_terminal
            .send(())
            .expect("original terminal must still be parked");
        let original = rx.recv().await.expect("original terminal");
        assert_eq!(original.kind, expected_kind);
        assert_eq!(original.body, expected_body);
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pure_settling_terminal_handoff_refuses_duplicate() {
        for effects_v1 in [false, true] {
            let suffix = if effects_v1 { "effects" } else { "baseline" };
            assert_pure_terminal_handoff_refuses_duplicate(
                &format!("pure-handoff-response-{suffix}"),
                effects_v1,
                DispatchOutcome::Response {
                    body: b"ok".to_vec(),
                    binary: false,
                },
                "response",
                b"ok",
            )
            .await;
            assert_pure_terminal_handoff_refuses_duplicate(
                &format!("pure-handoff-module-error-{suffix}"),
                effects_v1,
                DispatchOutcome::ModuleError(
                    br#"{"code":"module_error","message":"failed"}"#.to_vec(),
                ),
                "error",
                br#"{"code":"module_error","message":"failed"}"#,
            )
            .await;
        }
    }

    async fn assert_authoritative_pure_recheck_rejects_stale_admit(tag: &str, effects_v1: bool) {
        let profile = Arc::new(test_peer());
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store(tag);
        let inner: Arc<dyn EffectAdmission> = if effects_v1 {
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                EffectRegistry::new(),
            ))
        } else {
            Arc::new(RingAdmission::new())
        };
        let (admission, admit_parked, release_admit) = ParkSecondPureAdmit::new(inner);
        let (forwarder, mut rx) = pure_forwarder_with_admission(
            Arc::clone(&dispatch),
            Arc::new(admission),
            Arc::clone(&store),
            effects_v1,
        );
        let (terminal_parked, release_terminal) = park_pure_terminal(&store);
        let inbound = pure_call(1, effects_v1);

        forwarder.on_call(&profile.peers[0], inbound.clone()).await;
        wait_for_test_signal(terminal_parked, "original terminal must reach the handoff").await;

        let duplicate_forwarder = Arc::clone(&forwarder);
        let duplicate_profile = Arc::clone(&profile);
        let duplicate = tokio::spawn(async move {
            duplicate_forwarder
                .on_call(&duplicate_profile.peers[0], inbound)
                .await;
        });
        wait_for_test_signal(
            admit_parked,
            "duplicate must cache the pre-settlement Admit",
        )
        .await;

        release_terminal
            .send(())
            .expect("original terminal must still be parked");
        let original = rx.recv().await.expect("original terminal");
        assert_eq!(original.kind, "response");

        release_admit
            .send(())
            .expect("duplicate admission must still be parked");
        duplicate.await.expect("duplicate admission task");
        let refusal = rx.recv().await.expect("duplicate refusal");
        assert_eq!(error_code(&refusal), "fed_duplicate_effect");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn authoritative_pure_recheck_rejects_stale_admit() {
        assert_authoritative_pure_recheck_rejects_stale_admit("pure-recheck-baseline", false).await;
        assert_authoritative_pure_recheck_rejects_stale_admit("pure-recheck-effects", true).await;
    }

    #[tokio::test]
    async fn replacement_pure_copy_with_stale_admit_cannot_hide_a_running_ledgered_copy() {
        let profile = Arc::new(test_peer());
        let (store, dir) = temp_store("replacement-ledger-owner");
        let budget = ExecutionBudget::new(4);
        let admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (policy, parked, resume) = ParkSecondPureAdmit::new(Arc::clone(&admission));
        policy.calls.store(1, Ordering::SeqCst);
        let running = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"ran once".to_vec(),
            binary: false,
        }));
        let never_sent = Arc::new(FakeDispatch::quick(DispatchOutcome::NotDispatched(
            "replacement provider changed".into(),
            None,
        )));
        let (old_tx, mut old_rx) = mpsc::channel(4);
        let (new_tx, mut new_rx) = mpsc::channel(4);
        let old = Forwarder::with_execution_budget(
            Arc::clone(&running),
            admission,
            Arc::clone(&store),
            "fp".into(),
            Arc::clone(&budget),
            Duration::from_secs(30),
            true,
            4096,
            old_tx,
        );
        let replacement = Arc::new(Forwarder::with_execution_budget(
            Arc::clone(&never_sent),
            Arc::new(policy),
            Arc::clone(&store),
            "fp".into(),
            budget,
            Duration::from_secs(30),
            true,
            4096,
            new_tx,
        ));
        let duplicate = tokio::spawn({
            let profile = Arc::clone(&profile);
            let replacement = Arc::clone(&replacement);
            async move {
                replacement
                    .on_call(
                        &profile.peers[0],
                        effects_call(1, "stub", "stub_echo", false),
                    )
                    .await
            }
        });
        wait_for_test_signal(parked, "replacement read a stale pre-admission miss").await;
        old.on_call(
            &profile.peers[0],
            effects_call(1, "stub", "stub_echo", true),
        )
        .await;
        running.wait_call_entered().await;
        resume.send(()).unwrap();
        let refusal = recv_frame(&mut new_rx, "replacement must not dispatch").await;
        duplicate.await.unwrap();
        running.release_call();
        assert_eq!(
            recv_frame(&mut old_rx, "original ledgered response")
                .await
                .kind,
            "response"
        );
        assert_eq!(error_code(&refusal), "fed_duplicate_effect");
        assert_eq!(never_sent.calls.load(Ordering::SeqCst), 0);
        drop_forwarder_test_store(store, dir, (old, replacement)).await;
    }

    /// The original copy can be admitted, run, record its outcome and leave
    /// the registry entirely while the replacement copy still holds the
    /// ledger miss it read before. The replacement must notice that the
    /// effect's ownership changed and classify again, which finds the
    /// recorded outcome, instead of reserving the effect as free.
    #[tokio::test]
    async fn replacement_pure_copy_reclassifies_after_the_original_settles_and_leaves() {
        let profile = Arc::new(test_peer());
        let (store, dir) = temp_store("replacement-ledger-owner-left");
        let budget = ExecutionBudget::new(4);
        let admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (policy, parked, resume) = ParkSecondPureAdmit::new(Arc::clone(&admission));
        policy.calls.store(1, Ordering::SeqCst);
        let running = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"ran once".to_vec(),
            binary: false,
        }));
        let never_sent = Arc::new(FakeDispatch::quick(DispatchOutcome::NotDispatched(
            "replacement provider changed".into(),
            None,
        )));
        let (old_tx, mut old_rx) = mpsc::channel(4);
        let (new_tx, mut new_rx) = mpsc::channel(4);
        let old = Forwarder::with_execution_budget(
            Arc::clone(&running),
            admission,
            Arc::clone(&store),
            "fp".into(),
            Arc::clone(&budget),
            Duration::from_secs(30),
            true,
            4096,
            old_tx,
        );
        let replacement = Arc::new(Forwarder::with_execution_budget(
            Arc::clone(&never_sent),
            Arc::new(policy),
            Arc::clone(&store),
            "fp".into(),
            budget,
            Duration::from_secs(30),
            true,
            4096,
            new_tx,
        ));
        let duplicate = tokio::spawn({
            let profile = Arc::clone(&profile);
            let replacement = Arc::clone(&replacement);
            async move {
                replacement
                    .on_call(
                        &profile.peers[0],
                        effects_call(1, "stub", "stub_echo", false),
                    )
                    .await
            }
        });
        wait_for_test_signal(parked, "replacement read a stale pre-admission miss").await;
        old.on_call(
            &profile.peers[0],
            effects_call(1, "stub", "stub_echo", true),
        )
        .await;
        running.wait_call_entered().await;
        running.release_call();
        assert_eq!(
            recv_frame(&mut old_rx, "original ledgered response")
                .await
                .kind,
            "response"
        );
        resume.send(()).unwrap();
        let answer = recv_frame(&mut new_rx, "replacement answer").await;
        duplicate.await.unwrap();
        assert_eq!(
            answer.kind,
            "response",
            "the replacement must replay the recorded outcome, got {}",
            String::from_utf8_lossy(&answer.body)
        );
        assert_eq!(answer.body, b"ran once");
        assert_eq!(never_sent.calls.load(Ordering::SeqCst), 0);
        drop_forwarder_test_store(store, dir, (old, replacement)).await;
    }

    /// Pure admission whose every classification races another copy of the
    /// same effect that takes the effect and gives it up again before the
    /// classification returns.
    struct ChurningPureAdmit {
        inner: Arc<dyn EffectAdmission>,
        admits: AtomicUsize,
    }

    impl EffectAdmission for ChurningPureAdmit {
        fn effect_registry(&self) -> Arc<EffectRegistry> {
            self.inner.effect_registry()
        }

        fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
            self.admits.fetch_add(1, Ordering::SeqCst);
            let registry = self.inner.effect_registry();
            let other = registry
                .reserve(&call.effect, registry.new_owner(), CancellationToken::new())
                .expect("the racing copy takes the free effect");
            registry.release_ambiguous(&other);
            self.inner.admit(peer_fp, call)
        }

        fn settle(
            &self,
            peer_fp: &str,
            call: &CallMeta,
            outcome_kind: &str,
            body: &[u8],
            binary: bool,
        ) -> Result<(), String> {
            self.inner.settle(peer_fp, call, outcome_kind, body, binary)
        }
    }

    #[tokio::test]
    async fn pure_copy_whose_effect_keeps_changing_owner_is_outcome_unknown() {
        let profile = test_peer();
        let (store, dir) = temp_store("pure-owner-churn");
        let admission = Arc::new(ChurningPureAdmit {
            inner: Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                EffectRegistry::new(),
            )),
            admits: AtomicUsize::new(0),
        });
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (tx, mut rx) = mpsc::channel(4);
        let fwd = Forwarder::with_execution_budget(
            Arc::clone(&dispatch),
            Arc::clone(&admission) as Arc<dyn EffectAdmission>,
            Arc::clone(&store),
            "fp".into(),
            ExecutionBudget::new(4),
            Duration::from_secs(30),
            true,
            4096,
            tx,
        );
        fwd.on_call(
            &profile.peers[0],
            effects_call(1, "stub", "stub_echo", false),
        )
        .await;
        let answer = recv_frame(&mut rx, "churned pure copy").await;
        assert_eq!(error_code(&answer), "fed_dispatch_ambiguous");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert!(
            admission.admits.load(Ordering::SeqCst) > 1,
            "the copy must classify again before giving up"
        );
        drop_forwarder_test_store(store, dir, (fwd, admission)).await;
    }

    #[tokio::test]
    async fn replacement_pure_copy_cannot_admit_while_another_session_owns_pending_admission() {
        let profile = Arc::new(test_peer());
        let (store, dir) = temp_store("replacement-pending-ledger-owner");
        let budget = ExecutionBudget::new(4);
        let admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (pending, parked, resume) = ParkBeforeLedgerAdmission::new(Arc::clone(&admission));
        let original = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let never_sent = Arc::new(FakeDispatch::quick(DispatchOutcome::NotDispatched(
            "replacement provider changed".into(),
            None,
        )));
        let (old_tx, mut old_rx) = mpsc::channel(4);
        let (new_tx, mut new_rx) = mpsc::channel(4);
        let old = Arc::new(Forwarder::with_execution_budget(
            original,
            Arc::new(pending),
            Arc::clone(&store),
            "fp".into(),
            Arc::clone(&budget),
            Duration::from_secs(30),
            true,
            4096,
            old_tx,
        ));
        let replacement = Forwarder::with_execution_budget(
            Arc::clone(&never_sent),
            admission,
            Arc::clone(&store),
            "fp".into(),
            budget,
            Duration::from_secs(30),
            true,
            4096,
            new_tx,
        );
        let pending_call = tokio::spawn({
            let old = Arc::clone(&old);
            let profile = Arc::clone(&profile);
            async move {
                old.on_call(
                    &profile.peers[0],
                    effects_call(1, "stub", "stub_echo", true),
                )
                .await
            }
        });
        wait_for_test_signal(
            parked,
            "original owns admission but has not written a ledger row",
        )
        .await;
        replacement
            .on_call(
                &profile.peers[0],
                effects_call(1, "stub", "stub_echo", false),
            )
            .await;
        let refusal = recv_frame(&mut new_rx, "replacement pending-admission refusal").await;
        resume.send(()).unwrap();
        pending_call.await.unwrap();
        assert_eq!(
            recv_frame(&mut old_rx, "original must still run")
                .await
                .kind,
            "response"
        );
        assert_eq!(error_code(&refusal), "fed_duplicate_effect");
        assert_eq!(never_sent.calls.load(Ordering::SeqCst), 0);
        drop_forwarder_test_store(store, dir, (old, replacement)).await;
    }

    async fn drop_forwarder_test_store(
        store: Arc<FedStore>,
        dir: std::path::PathBuf,
        owners: impl Sized,
    ) {
        let gone = Arc::downgrade(&store);
        drop((owners, store));
        tokio::time::timeout(TEST_EVENT_DEADLINE, async {
            while gone.strong_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all test store owners must release the directory");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pure_in_flight_owner_refuses_ledgered_collision_before_durable_admission() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"pure".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("pure-first-ledger-collision");
        let admission = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (forwarder, mut rx) = pure_forwarder_with_admission(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            true,
        );
        let (terminal_parked, release_terminal) = park_pure_terminal(&store);

        forwarder.on_call(peer, pure_call(1, true)).await;
        wait_for_test_signal(
            terminal_parked,
            "pure terminal must remain owned during the collision",
        )
        .await;
        forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;

        assert_eq!(
            error_code(&rx.recv().await.expect("ledgered collision refusal")),
            "fed_duplicate_effect"
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );
        assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);

        release_terminal
            .send(())
            .expect("pure terminal must still be parked");
        let pure_terminal = rx.recv().await.expect("pure terminal");
        assert_eq!(pure_terminal.kind, "response");
        assert_eq!(pure_terminal.body, b"pure");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pure_settled_ring_refuses_ledgered_collision_before_durable_admission() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"pure".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("pure-settled-ledger-collision");
        let admission = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (forwarder, mut rx) = pure_forwarder_with_admission(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            true,
        );

        forwarder.on_call(peer, pure_call(1, true)).await;
        assert_eq!(rx.recv().await.expect("pure terminal").kind, "response");
        forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;

        assert_eq!(
            error_code(&rx.recv().await.expect("ledgered collision refusal")),
            "fed_duplicate_effect"
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );
        assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_ledgered_owner_refuses_reverse_pure_collision() {
        let profile = Arc::new(test_peer());
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ledgered".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-pending-pure-collision");
        let inner: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (admission, admission_parked, release_admission) =
            ParkBeforeLedgerAdmission::new(inner);
        let (tx, mut rx) = mpsc::channel(64);
        let forwarder = Arc::new(Forwarder::new(
            Arc::clone(&dispatch),
            Arc::new(admission),
            Arc::clone(&store),
            "fp".to_string(),
            4,
            Duration::from_secs(30),
            true,
            4096,
            tx,
        ));

        let ledgered_forwarder = Arc::clone(&forwarder);
        let ledgered_profile = Arc::clone(&profile);
        // The call is held parked while the colliding pure call is refused, so
        // its deadline runs on the wall clock for that whole time. The property
        // under test is the collision refusal, not the deadline: with the
        // shared 5 s deadline a loaded machine can expire the parked call and
        // turn its terminal into fed_deadline, failing the response assertion
        // below for a reason unrelated to what this test checks.
        let mut ledgered_call = effects_call(1, "stub", "stub_echo", true);
        ledgered_call.deadline_ms = 600_000;
        let ledgered = tokio::spawn(async move {
            ledgered_forwarder
                .on_call(&ledgered_profile.peers[0], ledgered_call)
                .await;
        });
        wait_for_test_signal(
            admission_parked,
            "ledgered admission must park after publishing its pending owner",
        )
        .await;

        forwarder
            .on_call(&profile.peers[0], pure_call(1, true))
            .await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "the pure collision refusal").await),
            "fed_duplicate_effect"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );

        release_admission
            .send(())
            .expect("ledgered admission must still be parked");
        // The released admission finishes promptly; on a hang, abort the
        // spawned call so it cannot outlive the failure.
        let abort = ledgered.abort_handle();
        tokio::time::timeout(TEST_EVENT_DEADLINE, ledgered)
            .await
            .unwrap_or_else(|_| {
                abort.abort();
                panic!("timed out waiting for the released ledgered admission to return")
            })
            .expect("ledgered admission task");
        let terminal = recv_frame(&mut rx, "the admitted call's recorded terminal").await;
        assert_eq!(terminal.kind, "response");
        assert_eq!(terminal.body, b"ledgered");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert!(matches!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn occupied_promotion_preserves_owner_and_abandons_committed_row() {
        let profile = Arc::new(test_peer());
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"must-not-dispatch".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("occupied-ledger-promotion");
        let (forwarder, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        let forwarder = Arc::new(forwarder);
        let (promotion_parked, promotion_parked_rx) = std::sync::mpsc::channel();
        let (release_promotion, release_promotion_rx) = std::sync::mpsc::channel();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::AfterAdmittedFsyncBeforeDispatch, move || {
                promotion_parked
                    .send(())
                    .expect("test must observe committed promotion");
                release_promotion_rx
                    .recv_timeout(Duration::from_secs(30))
                    .expect("test must release committed promotion");
            });

        let call_forwarder = Arc::clone(&forwarder);
        let call_profile = Arc::clone(&profile);
        let call = tokio::spawn(async move {
            call_forwarder
                .on_call(
                    &call_profile.peers[0],
                    effects_call(1, "stub", "stub_echo", true),
                )
                .await;
        });
        wait_for_test_signal(
            promotion_parked_rx,
            "committed ledger admission must park before promotion",
        )
        .await;

        // A pure reservation can no longer be made while the ledgered call
        // holds the effect in the registry, so the occupant is put straight
        // into the settled ring, which promotion must also treat as taken.
        forwarder
            .effect_registry
            .settle_without_reservation(&effect(1), None)
            .expect("test must install a pure owner before ledgered promotion");
        release_promotion
            .send(())
            .expect("committed promotion must still be parked");
        call.await.expect("ledgered promotion task");

        assert_eq!(
            error_code(&rx.recv().await.expect("defensive promotion refusal")),
            "fed_dispatch_ambiguous"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert!(forwarder.effect_registry.contains(&effect(1)));
        assert_eq!(forwarder.execution_budget.available_permits(), 4);
        assert_eq!(store.queued_orphan_releases("fp"), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ambiguous_pure_terminal_removes_in_flight_without_settling_ring() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Ambiguous(
            "outcome unknown".to_string(),
        )));
        let admission = Arc::new(RingAdmission::new());
        let (store, dir) = temp_store("pure-ambiguous-no-settle");
        let (forwarder, mut rx) = pure_forwarder_with_admission(
            Arc::clone(&dispatch),
            admission.clone(),
            Arc::clone(&store),
            false,
        );

        forwarder.on_call(peer, pure_call(1, false)).await;
        assert_eq!(
            error_code(&rx.recv().await.unwrap()),
            FED_DISPATCH_AMBIGUOUS
        );
        assert_eq!(forwarder.in_flight(), 0);
        assert!(!admission.pure_is_settled(&effect(1)));

        forwarder.on_call(peer, pure_call(1, false)).await;
        assert_eq!(
            error_code(&rx.recv().await.unwrap()),
            FED_DISPATCH_AMBIGUOUS
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 2);
        assert!(!admission.pure_is_settled(&effect(1)));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn duplicate_effect_is_refused_in_flight_and_settled() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        // Slow dispatch keeps effect 1 in flight for the first duplicate.
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response {
                body: b"ok".to_vec(),
                binary: false,
            },
            Duration::from_millis(200),
        ));
        let (store, dir) = temp_store("dup");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        // In-flight duplicate.
        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let first = rx.recv().await.unwrap();
        assert_eq!(error_code(&first), "fed_duplicate_effect");

        // Original settles.
        let second = rx.recv().await.unwrap();
        assert_eq!(second.kind, "response");

        // Settled duplicate (replay after terminal): still refused.
        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let third = rx.recv().await.unwrap();
        assert_eq!(error_code(&third), "fed_duplicate_effect");

        assert_eq!(
            dispatch.calls.load(Ordering::SeqCst),
            1,
            "duplicates must never dispatch"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn busy_over_max_in_flight() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response {
                body: vec![],
                binary: false,
            },
            Duration::from_millis(300),
        ));
        let (store, dir) = temp_store("busy");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 2);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        fwd.on_call(peer, call(2, "stub", "stub_echo")).await;
        fwd.on_call(peer, call(3, "stub", "stub_echo")).await;

        // The refusal's frame waits for its audit row on the session's audit
        // queue, so on a slow disk it can arrive after the two responses.
        // Only the set of frames is fixed: one refusal, two responses.
        let mut frames = Vec::new();
        for _ in 0..3 {
            frames.push(rx.recv().await.unwrap());
        }
        let refusals: Vec<_> = frames.iter().filter(|f| f.kind == "error").collect();
        assert_eq!(refusals.len(), 1);
        assert_eq!(error_code(refusals[0]), "fed_busy");
        assert_eq!(
            frames.iter().filter(|f| f.kind == "response").count(),
            2,
            "the two admitted calls settle normally; only one call was refused"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A refusal must not hold the session's frame loop while its audit row
    /// waits for the store: the loop gets the refusal back at once, and the
    /// refusal's frame still goes out only after its row is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_refusal_does_not_hold_the_frame_loop_on_its_audit_row() {
        let profile = test_peer();
        let peer = profile.peers[0].clone();
        let dispatch = Arc::new(FakeDispatch::never());
        let (store, dir) = temp_store("busy-refusal-off-loop");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 0);
        let fwd = Arc::new(fwd);
        // SQLite's write lock, taken from a second connection, makes every
        // audit row wait. The store's busy timeout is 5 s, longer than the
        // bound below, so a refusal that wrote its row inline would still be
        // waiting.
        let writer = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let returned = tokio::time::timeout(
            Duration::from_secs(2),
            fwd.on_session_call(&peer, call(1, "stub", "stub_echo")),
        )
        .await;
        // The same refusal sent the way the session sends it must still wait
        // for its row.
        let queued = tokio::spawn({
            let fwd = Arc::clone(&fwd);
            let peer = peer.clone();
            async move { fwd.on_call(&peer, call(2, "stub", "stub_echo")).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let early_frame = rx.try_recv().ok();
        writer.execute_batch("ROLLBACK").unwrap();
        let refusal = returned
            .expect("the refusal held the frame loop while its row waited for the store")
            .expect("an over-cap call is refused");
        assert_eq!(error_code(&refusal), "fed_busy");
        assert!(
            early_frame.is_none(),
            "a refusal frame went out before its row: {early_frame:?}"
        );
        tokio::time::timeout(TERMINAL_HANG_GUARD, queued)
            .await
            .expect("the queued refusal is sent once its row is written")
            .unwrap();
        let frame = recv_frame(&mut rx, "the queued refusal").await;
        assert_eq!(frame.effect, effect(2));
        assert_eq!(error_code(&frame), "fed_busy");
        assert_eq!(
            audit_decisions(&dir, &effect(2)),
            vec!["fed_busy".to_string()]
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A burst of refusals keeps one audit row each, but the rows queued
    /// together are written in one transaction instead of one commit apiece.
    #[tokio::test]
    async fn a_burst_of_refusals_writes_its_audit_rows_in_fewer_commits() {
        const BURST: u64 = 16;
        let profile = test_peer();
        let peer = profile.peers[0].clone();
        let dispatch = Arc::new(FakeDispatch::never());
        let (store, dir) = temp_store("busy-refusal-burst");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 0);
        let fwd = Arc::new(fwd);
        let commits = store.count_writer_commits();
        // Hold the write lock while the burst arrives, so every refusal is
        // waiting on the store at once, as under load.
        let writer = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let calls: Vec<_> = (1..=BURST)
            .map(|seq| {
                let fwd = Arc::clone(&fwd);
                let peer = peer.clone();
                tokio::spawn(
                    async move { fwd.on_call(&peer, call(seq, "stub", "stub_echo")).await },
                )
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;
        writer.execute_batch("ROLLBACK").unwrap();
        for task in calls {
            tokio::time::timeout(TERMINAL_HANG_GUARD, task)
                .await
                .expect("every refusal is sent")
                .unwrap();
        }
        let mut refused = std::collections::BTreeSet::new();
        for _ in 0..BURST {
            let frame = recv_frame(&mut rx, "a burst refusal").await;
            assert_eq!(error_code(&frame), "fed_busy");
            refused.insert(frame.effect.seq);
        }
        assert_eq!(refused, (1..=BURST).collect());
        for seq in 1..=BURST {
            assert_eq!(
                audit_decisions(&dir, &effect(seq)),
                vec!["fed_busy".to_string()],
                "refusal {seq} keeps its own audit row"
            );
        }
        let commits = commits.load(Ordering::SeqCst);
        assert!(
            (1..BURST as usize).contains(&commits),
            "{BURST} refusals took {commits} commits"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A group commit that fails must not lose every row in the group: the
    /// rows are written again one at a time, so only a row that fails on its
    /// own is missing. Every frame still goes out.
    #[tokio::test]
    async fn a_failed_audit_group_commit_falls_back_to_one_row_at_a_time() {
        const BURST: u64 = 8;
        let profile = test_peer();
        let peer = profile.peers[0].clone();
        let dispatch = Arc::new(FakeDispatch::never());
        let (store, dir) = temp_store("busy-refusal-group-failure");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 0);
        let fwd = Arc::new(fwd);
        // The first group commit fails, whatever the group holds.
        store.fault_hooks().arm(FaultPoint::BeforeAuditBatchCommit);
        let writer = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let calls: Vec<_> = (1..=BURST)
            .map(|seq| {
                let fwd = Arc::clone(&fwd);
                let peer = peer.clone();
                tokio::spawn(
                    async move { fwd.on_call(&peer, call(seq, "stub", "stub_echo")).await },
                )
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        writer.execute_batch("ROLLBACK").unwrap();
        for task in calls {
            tokio::time::timeout(TERMINAL_HANG_GUARD, task)
                .await
                .expect("every refusal is sent")
                .unwrap();
        }
        let mut refused = std::collections::BTreeSet::new();
        for _ in 0..BURST {
            refused.insert(recv_frame(&mut rx, "a refusal").await.effect.seq);
        }
        assert_eq!(refused, (1..=BURST).collect());
        for seq in 1..=BURST {
            assert_eq!(
                audit_decisions(&dir, &effect(seq)),
                vec!["fed_busy".to_string()],
                "refusal {seq} lost its audit row with the failed group"
            );
        }

        // A row that fails on its own as well is logged and its frame still
        // goes out, as for an inline write.
        store
            .fault_hooks()
            .arm_times(FaultPoint::BeforeAuditBatchCommit, 2);
        fwd.on_call(&peer, call(BURST + 1, "stub", "stub_echo"))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the refusal whose row failed")
                .await
                .effect
                .seq,
            BURST + 1
        );
        assert!(audit_decisions(&dir, &effect(BURST + 1)).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn execution_budget_resize_grandfathers_existing_dispatches() {
        let budget = ExecutionBudget::new(2);
        let first = budget.try_acquire().unwrap();
        let second = budget.try_acquire().unwrap();

        budget.resize(1);
        assert!(budget.try_acquire().is_none());
        drop(first);
        assert!(budget.try_acquire().is_none());
        drop(second);
        assert_eq!(budget.available_permits(), 1);

        budget.resize(3);
        assert_eq!(budget.available_permits(), 3);
    }

    #[tokio::test]
    async fn ledgered_advisory_keeps_shared_execution_permit_across_sessions() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"truth".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("execution-advisory");
        let budget = ExecutionBudget::new(1);
        let effect_registry = EffectRegistry::new();
        let (first_tx, mut first_rx) = mpsc::channel(4);
        let first = Forwarder::with_execution_budget(
            Arc::clone(&dispatch),
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                Arc::clone(&effect_registry),
            )),
            Arc::clone(&store),
            "fp".to_string(),
            Arc::clone(&budget),
            Duration::from_secs(2),
            true,
            4096,
            first_tx,
        );
        let (replacement_tx, mut replacement_rx) = mpsc::channel(4);
        let replacement = Forwarder::with_execution_budget(
            Arc::clone(&dispatch),
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                Arc::clone(&effect_registry),
            )),
            Arc::clone(&store),
            "fp".to_string(),
            Arc::clone(&budget),
            Duration::from_secs(2),
            true,
            4096,
            replacement_tx,
        );

        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = 30_000;
        first.on_call(peer, inbound).await;
        dispatch.wait_call_entered().await;

        first.on_cancel(&effect(1));
        assert_eq!(error_code(&first_rx.recv().await.unwrap()), "fed_cancelled");
        assert_eq!(budget.available_permits(), 0);

        replacement
            .on_call(peer, effects_call(2, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(&replacement_rx.recv().await.unwrap()),
            "fed_busy"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);

        dispatch.release_call();
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if matches!(
                    store.ledger_lookup("fp", &effect(1)).unwrap(),
                    LedgerAnswer::Recorded {
                        ref kind,
                        ref body,
                        ..
                    } if kind == "response" && body == b"truth"
                ) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the released dispatch must settle the ledger");
        assert_eq!(budget.available_permits(), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: b"truth".to_vec(),
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn fed_busy_is_emitted_before_any_admitted_row() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response {
                body: Vec::new(),
                binary: false,
            },
            Duration::from_millis(100),
        ));
        let (store, dir) = temp_store("execution-busy-row");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            1,
            64,
            u64::MAX,
            Duration::from_secs(2),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        fwd.on_call(peer, effects_call(2, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "the second call's fed_busy refusal").await),
            "fed_busy"
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect(2)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            },
            "a busy refusal must remain proof that dispatch was never admitted"
        );
        assert_eq!(
            recv_frame(&mut rx, "the admitted call's recorded terminal")
                .await
                .kind,
            "response"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn zero_dispatch_refusal_does_not_try_to_acquire_an_execution_slot() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("execution-zero-dispatch");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 0);

        fwd.on_call(peer, call(1, "stub", "stub_hidden")).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        fwd.on_call(peer, call(2, "stub", "stub_echo")).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_busy");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn deadline_wins_over_slow_module_and_cancels_loopback() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response {
                body: b"too late".to_vec(),
                binary: false,
            },
            Duration::from_secs(30),
        ));
        let (store, dir) = temp_store("deadline");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut c = call(1, "stub", "stub_echo");
        c.deadline_ms = 100;
        fwd.on_call(peer, c).await;

        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_deadline");
        // The abandoned corr got a loopback CANCEL (§8.4).
        assert_eq!(dispatch.cancels.load(Ordering::SeqCst), 1);

        // Terminal-winner: nothing else arrives for that effect.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), rx.recv())
                .await
                .is_err(),
            "no second terminal may follow the deadline winner"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Deadline far above any real-time delay before admission starts, so the
    /// forwarder's wall-clock check before spawning the admission never refuses
    /// first. The tests fire this deadline by advancing tokio's paused clock,
    /// which is what the forwarder's deadline timer runs on.
    const PARKED_ADMISSION_DEADLINE_MS: u64 = 60_000;

    struct ParkedDeadlineRun {
        store: Arc<FedStore>,
        dir: std::path::PathBuf,
        dispatch: Arc<FakeDispatch>,
        forwarder: Arc<Forwarder<FakeDispatch>>,
        /// `committed` of the ledger admission that ran after the deadline.
        committed: bool,
        /// The drain gauge right after the deadline released the call, while
        /// the admission was still parked.
        gauge_while_parked: u64,
        abandoned: std::sync::mpsc::Receiver<()>,
    }

    /// Park the blocking ledger admission at `park`, fire the call's deadline
    /// while it is parked, confirm the peer got `fed_deadline`, then let the
    /// admission finish and wait until it has returned. Every step is ordered by
    /// a channel or the paused clock, so the interleaving is the same each run.
    /// Requires a paused current-thread runtime: tokio does not auto-advance a
    /// paused clock while a `spawn_blocking` task runs, so the deadline fires
    /// only when the explicit `advance` below moves the clock.
    async fn ledgered_deadline_while_admission_parked(
        tag: &str,
        park: AdmissionPark,
    ) -> ParkedDeadlineRun {
        let profile = Arc::new(test_peer());
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"must-not-run".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store(tag);
        let (admission, handles) = SteppedLedgerAdmission::new(Arc::clone(&store), park);
        let SteppedLedgerAdmissionHandles {
            parked,
            release,
            returned,
            abandoned,
        } = handles;
        let (tx, mut rx) = mpsc::channel(1);
        let forwarder = Arc::new(Forwarder::new(
            Arc::clone(&dispatch),
            Arc::new(admission),
            Arc::clone(&store),
            "fp".to_string(),
            1,
            Duration::from_secs(5),
            true,
            4096,
            tx,
        ));
        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = PARKED_ADMISSION_DEADLINE_MS;
        let owner = {
            let forwarder = Arc::clone(&forwarder);
            let profile = Arc::clone(&profile);
            tokio::spawn(async move { forwarder.on_call(&profile.peers[0], inbound).await })
        };

        wait_for_test_signal(parked, "ledger admission must reach its park point").await;
        tokio::time::advance(Duration::from_millis(PARKED_ADMISSION_DEADLINE_MS)).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_deadline");
        owner.await.expect("call owner task");
        // The deadline releases the execution slot at once, even though the
        // admission transaction is still parked.
        assert_eq!(forwarder.execution_budget.available_permits(), 1);
        let gauge_while_parked = forwarder.drain.ledgered_in_flight();

        release
            .send(())
            .expect("ledger admission must still be parked");
        let committed =
            tokio::task::spawn_blocking(move || returned.recv_timeout(Duration::from_secs(30)))
                .await
                .expect("admission return waiter must not panic")
                .expect("released ledger admission must return");
        ParkedDeadlineRun {
            store,
            dir,
            dispatch,
            forwarder,
            committed,
            gauge_while_parked,
            abandoned,
        }
    }

    /// The deadline wins after the admission has taken its execution slot and
    /// committed the admitted row, but before the forwarder has seen that
    /// result. The committed row has no dispatcher left, and the call never
    /// reached the module, so the admission thread records the row as never
    /// dispatched: reconciliation can then prove the call did not run.
    #[tokio::test(start_paused = true)]
    async fn ledgered_admission_deadline_releases_permit_and_suppresses_late_commit() {
        let run = ledgered_deadline_while_admission_parked(
            "ledgered-admission-deadline",
            AdmissionPark::AfterCommit,
        )
        .await;
        assert!(run.committed, "the parked transaction must commit its row");
        // The released call gave its execution slot back at once, but its
        // committed row is not settled yet, so a drain must still count it.
        assert_eq!(
            run.gauge_while_parked, 1,
            "the committed row lost its drain unit before its proof was written"
        );
        let abandoned = run.abandoned;
        // Hang guard only: the admission thread settles the row as soon as it
        // learns the owner is gone, but on its own thread, so the test waits
        // for that signal instead of assuming it already happened.
        tokio::task::spawn_blocking(move || abandoned.recv_timeout(Duration::from_secs(30)))
            .await
            .expect("settlement waiter must not panic")
            .expect("a late admitted-row commit must be settled");

        assert_eq!(
            run.store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotDispatched
        );
        assert_eq!(run.store.queued_orphan_releases("fp"), 0);
        assert_eq!(run.store.ledger_usage("fp").unwrap().reserved_bytes, 0);
        assert_eq!(
            audit_records(&run.dir, &effect(1))
                .into_iter()
                .filter(|(decision, _, _)| decision == "settled")
                .map(|(_, outcome, _)| outcome)
                .collect::<Vec<_>>(),
            vec![Some("not_dispatched".to_string())]
        );
        assert_eq!(run.dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(run.forwarder.execution_budget.available_permits(), 1);
        // The proof is written on a blocking thread, and the paused clock
        // does not move while it runs, so poll from a blocking thread too.
        let drain = Arc::clone(&run.forwarder.drain);
        let settled = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + TERMINAL_HANG_GUARD;
            while drain.ledgered_in_flight() != 0 {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            true
        })
        .await
        .unwrap();
        assert!(
            settled,
            "the drain unit is given back once the proof is written"
        );
        std::fs::remove_dir_all(&run.dir).ok();
    }

    /// A ledgered call that gave up before its admission transaction ran
    /// keeps its effect registered until that transaction has ended, so a
    /// pure copy of the effect cannot run while the transaction could still
    /// commit a row. Once it has rolled back, the effect is free.
    #[tokio::test(start_paused = true)]
    async fn released_ledgered_admission_holds_its_effect_until_the_transaction_ends() {
        let profile = Arc::new(test_peer());
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"must-not-run".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("released-admission-hold");
        let (admission, handles) =
            SteppedLedgerAdmission::new(Arc::clone(&store), AdmissionPark::BeforeTransaction);
        let (tx, mut rx) = mpsc::channel(1);
        let forwarder = Arc::new(Forwarder::new(
            Arc::clone(&dispatch),
            Arc::new(admission),
            Arc::clone(&store),
            "fp".to_string(),
            2,
            Duration::from_secs(5),
            true,
            4096,
            tx,
        ));
        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = PARKED_ADMISSION_DEADLINE_MS;
        let owner = {
            let forwarder = Arc::clone(&forwarder);
            let profile = Arc::clone(&profile);
            tokio::spawn(async move { forwarder.on_call(&profile.peers[0], inbound).await })
        };
        wait_for_test_signal(handles.parked, "ledger admission must park").await;
        tokio::time::advance(Duration::from_millis(PARKED_ADMISSION_DEADLINE_MS)).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_deadline");
        owner.await.expect("call owner task");

        forwarder
            .on_call(
                &profile.peers[0],
                effects_call(1, "stub", "stub_echo", false),
            )
            .await;
        assert_eq!(
            error_code(&rx.recv().await.unwrap()),
            "fed_duplicate_effect",
            "the parked transaction may still commit, so the effect is not free"
        );

        handles
            .release
            .send(())
            .expect("ledger admission must still be parked");
        let returned = handles.returned;
        let committed =
            tokio::task::spawn_blocking(move || returned.recv_timeout(Duration::from_secs(30)))
                .await
                .unwrap()
                .expect("released ledger admission must return");
        assert!(!committed, "a released call's transaction commits nothing");
        let registry = Arc::clone(&forwarder.effect_registry);
        let released = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + TERMINAL_HANG_GUARD;
            while !registry.ledgered_dispatching(&effect(1)).is_empty() {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            true
        })
        .await
        .unwrap();
        assert!(released, "the entry ends once the transaction thread ends");

        forwarder
            .on_call(
                &profile.peers[0],
                effects_call(1, "stub", "stub_echo", false),
            )
            .await;
        assert_eq!(rx.recv().await.unwrap().kind, "response");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        drop_forwarder_test_store(store, dir, forwarder).await;
    }

    /// The deadline wins before the admission transaction has taken its
    /// execution slot. The slot acquisition then fails, the transaction rolls
    /// back, and there is no row, reservation, or orphan at all. This is the
    /// state a 1 ms deadline occasionally produced, and it is correct.
    #[tokio::test(start_paused = true)]
    async fn ledgered_admission_deadline_before_slot_acquire_commits_nothing() {
        let run = ledgered_deadline_while_admission_parked(
            "ledgered-deadline-before-acquire",
            AdmissionPark::BeforeTransaction,
        )
        .await;
        assert!(
            !run.committed,
            "a released owner must refuse the execution slot"
        );
        assert_eq!(run.gauge_while_parked, 0);
        assert_eq!(
            run.store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            }
        );
        assert_eq!(run.store.ledger_usage("fp").unwrap().reserved_bytes, 0);
        assert_eq!(run.store.ledger_quota_usage("fp").unwrap(), (0, 0));
        assert_eq!(run.store.queued_orphan_releases("fp"), 0);
        assert!(
            run.abandoned.try_recv().is_err(),
            "nothing committed, so nothing may be abandoned"
        );
        assert_eq!(run.dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            run.dispatch.cancels.load(Ordering::SeqCst),
            0,
            "an admission deadline sends fed_deadline before dispatch.cancel can run"
        );
        assert_eq!(run.forwarder.execution_budget.available_permits(), 1);
        std::fs::remove_dir_all(&run.dir).ok();
    }

    #[tokio::test]
    async fn pending_cancel_releases_a_late_committed_reservation() {
        let profile = Arc::new(test_peer());
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("pending-admission-cancel");
        let admission = Arc::new(DelayedLedgerAdmission::new(
            Arc::clone(&store),
            Duration::from_millis(50),
        ));
        let (tx, mut rx) = mpsc::channel(1);
        let forwarder = Arc::new(Forwarder::new(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            "fp".to_string(),
            1,
            Duration::from_secs(1),
            true,
            4096,
            tx,
        ));
        let call = effects_call(1, "stub", "stub_echo", true);
        let effect = call.effect.clone();
        let owner = {
            let forwarder = Arc::clone(&forwarder);
            let profile = Arc::clone(&profile);
            tokio::spawn(async move { forwarder.on_call(&profile.peers[0], call).await })
        };
        wait_for_live_reservation(&store, &effect).await;
        forwarder.on_cancel(&effect);
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_cancelled");
        owner.await.unwrap();
        wait_for_not_dispatched(&store, &effect).await;
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(forwarder.execution_budget.available_permits(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pending_shutdown_releases_a_late_committed_reservation() {
        let profile = Arc::new(test_peer());
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("pending-admission-shutdown");
        let admission = Arc::new(DelayedLedgerAdmission::new(
            Arc::clone(&store),
            Duration::from_millis(50),
        ));
        let (tx, mut rx) = mpsc::channel(1);
        let forwarder = Arc::new(Forwarder::new(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            "fp".to_string(),
            1,
            Duration::from_secs(1),
            true,
            4096,
            tx,
        ));
        let call = effects_call(1, "stub", "stub_echo", true);
        let effect = call.effect.clone();
        let owner = {
            let forwarder = Arc::clone(&forwarder);
            let profile = Arc::clone(&profile);
            tokio::spawn(async move { forwarder.on_call(&profile.peers[0], call).await })
        };
        wait_for_live_reservation(&store, &effect).await;
        forwarder.shutdown();
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_session_closed");
        owner.await.unwrap();
        wait_for_not_dispatched(&store, &effect).await;
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(forwarder.execution_budget.available_permits(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn owner_abort_after_commit_records_the_row_not_dispatched_without_restarting() {
        let profile = Arc::new(test_peer());
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("pending-owner-abort");
        let admission = Arc::new(DelayedLedgerAdmission::new(
            Arc::clone(&store),
            Duration::from_millis(50),
        ));
        let (tx, _rx) = mpsc::channel(1);
        let forwarder = Arc::new(Forwarder::new(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            "fp".to_string(),
            1,
            Duration::from_secs(1),
            true,
            4096,
            tx,
        ));
        let call = effects_call(1, "stub", "stub_echo", true);
        let effect = call.effect.clone();
        let owner = {
            let forwarder = Arc::clone(&forwarder);
            let profile = Arc::clone(&profile);
            tokio::spawn(async move { forwarder.on_call(&profile.peers[0], call).await })
        };
        wait_for_live_reservation(&store, &effect).await;
        owner.abort();
        let _ = owner.await;
        wait_for_not_dispatched(&store, &effect).await;
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(forwarder.execution_budget.available_permits(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn admission_failure_after_slot_acquisition_releases_permit_without_a_row() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: Vec::new(),
            binary: false,
        }));
        let (store, dir) = temp_store("pending-admission-store-failure");
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerAdmitRowBeforeCounter);
        let (forwarder, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            1,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        let call = effects_call(1, "stub", "stub_echo", true);
        let effect = call.effect.clone();
        forwarder.on_call(peer, call).await;
        assert_eq!(
            error_code(
                &recv_frame(
                    &mut rx,
                    "the fed_internal refusal of the failed ledger admission"
                )
                .await
            ),
            "fed_internal"
        );
        assert_eq!(forwarder.execution_budget.available_permits(), 1);
        assert_eq!(
            store.ledger_usage("fp").unwrap(),
            crate::store::LedgerUsage::default()
        );
        assert_eq!(store.queued_orphan_releases("fp"), 0);
        assert_eq!(
            store.ledger_lookup("fp", &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pure_expired_deadline_skips_dispatch_without_ledger_state() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"must not run".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("pure-expired-deadline");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
        let mut inbound = call(1, "stub", "stub_echo");
        inbound.deadline_ms = 0;

        fwd.on_call(peer, inbound).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_deadline");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
        assert_eq!(store.ledger_meta_get("fp", INC).unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn membership_drain_waits_for_ledger_terminal_without_force_cancel() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response {
                body: br"{}".to_vec(),
                binary: false,
            },
            Duration::from_millis(50),
        ));
        let (store, dir) = temp_store("membership-drain-terminal");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        let effect = effect(1);
        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        fwd.drain_until(Instant::now() + Duration::from_secs(1))
            .await;
        let terminal = recv_frame(&mut rx, "the admitted call's recorded terminal").await;
        assert_eq!(terminal.kind, "response");
        assert_eq!(dispatch.cancels.load(Ordering::SeqCst), 0);
        assert_eq!(fwd.in_flight(), 0);
        let row = store.ledger_lookup("fp", &effect).unwrap();
        assert!(matches!(row, LedgerAnswer::Recorded { .. }), "row: {row:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn cancel_aborts_in_flight_dispatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response {
                body: vec![],
                binary: false,
            },
            Duration::from_secs(30),
        ));
        let (store, dir) = temp_store("cancel");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        wait_for_dispatch_entry(&dispatch).await;
        fwd.on_cancel(&effect(1));

        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_cancelled");
        assert_eq!(dispatch.cancels.load(Ordering::SeqCst), 1);

        // Cancel for an unknown/settled effect: no-op, no frame.
        fwd.on_cancel(&effect(99));
        assert!(tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await
            .is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn reserved_module_error_is_rewrapped_with_serving_authored_detail() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let module_error = br#"{"code":"fed_busy","message":"module completed the mutation before returning this error"}"#;
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.to_vec(),
        )));
        let (store, dir) = temp_store("module-error-reserved-code");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx
            .recv()
            .await
            .expect("reserved module error gets a terminal");
        assert_eq!(frame.kind, "error");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap(),
            json!({
                "code": "executor_error",
                "message": "module used a reserved federation error code",
                "detail": {
                    "code": "fed_busy",
                    "message": "module completed the mutation before returning this error",
                },
            })
        );
        assert_eq!(
            audit_details(&dir, &effect(1)),
            vec![Some(
                "fed_busy: module completed the mutation before returning this error".to_string()
            )]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    fn generated_reserved_module_error_vector() -> serde_json::Value {
        let module_error = serde_json::to_vec(&subc_protocol::ErrorBody::new(
            "fed_busy".to_string(),
            "module completed the mutation before returning this error".to_string(),
        ))
        .expect("module ErrorBody serialization cannot fail");
        let frame = match dispatch_outcome_to_frame(
            &effect(1),
            "stub",
            DispatchOutcome::ModuleError(module_error.clone()),
            false,
        ) {
            DispatchFrame::Terminal { frame, .. } => frame,
            DispatchFrame::Ambiguous | DispatchFrame::NotDispatched { .. } => {
                panic!("module error must produce a terminal")
            }
        };

        json!({
            "name": "module_error_reserved_fed_busy",
            "note": "a module error using the reserved fed_busy code is wrapped by the serving relay",
            "module_error": serde_json::from_slice::<serde_json::Value>(&module_error)
                .expect("generated module ErrorBody must be JSON"),
            "terminal": {
                "kind": frame.kind,
                "body": serde_json::from_slice::<serde_json::Value>(&frame.body)
                    .expect("generated relay terminal must be JSON"),
            },
        })
    }

    #[test]
    fn reserved_module_error_vector_matches_production_relay() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/fed-wire/module-error-relay.jsonl"),
        )
        .expect("fed-wire module-error relay vector must be present");
        let vectors: Vec<serde_json::Value> = raw
            .lines()
            .filter(|line| !line.trim_start().starts_with("//") && !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("module-error relay vector must parse"))
            .collect();
        assert_eq!(
            vectors.len(),
            1,
            "vector count is pinned so a truncated file fails loudly"
        );
        assert_eq!(vectors, vec![generated_reserved_module_error_vector()]);
    }

    #[tokio::test]
    async fn ordinary_module_errors_relay_byte_identical() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        for (seq, module_error, code, message) in [
            (
                1,
                br#"{ "message" : "already wrapped", "code" : "executor_error" }"#.as_slice(),
                "executor_error",
                "already wrapped",
            ),
            (
                2,
                br#"{"code":"invalid_request","message":"ordinary rejection","details":{"field":"name"}}"#.as_slice(),
                "invalid_request",
                "ordinary rejection",
            ),
        ] {
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
                module_error.to_vec(),
            )));
            let tag = format!("module-error-ordinary-{seq}");
            let (store, dir) = temp_store(&tag);
            let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

            fwd.on_call(peer, call(seq, "stub", "stub_echo")).await;
            let frame = rx.recv().await.expect("ordinary module error gets a terminal");
            assert_eq!(frame.kind, "error");
            assert_eq!(
                frame.body, module_error,
                "ordinary module ErrorBody must relay byte-exact for {code}"
            );
            assert_eq!(
                audit_details(&dir, &effect(seq)),
                vec![Some(format!("{code}: {message}"))]
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[tokio::test]
    async fn every_not_sent_fed_code_in_module_error_is_rewrapped() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        for (index, code) in [
            "fed_busy",
            "fed_ledger_full",
            "fed_not_exposed",
            "fed_bad_call",
            "fed_unknown_module",
            "fed_duplicate_effect",
            "fed_internal",
            "fed_target_unavailable",
        ]
        .into_iter()
        .enumerate()
        {
            let seq = u64::try_from(index + 1).unwrap();
            let message = format!("module body for {code}");
            let module_error = serde_json::to_vec(&json!({
                "code": code,
                "message": message,
            }))
            .unwrap();
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
                module_error,
            )));
            let tag = format!("module-error-proof-code-{seq}");
            let (store, dir) = temp_store(&tag);
            let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

            fwd.on_call(peer, call(seq, "stub", "stub_echo")).await;
            let frame = rx
                .recv()
                .await
                .expect("reserved module error gets a terminal");
            let wrapped: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(
                wrapped["code"], "executor_error",
                "wrong wrapper for {code}"
            );
            assert_eq!(wrapped["detail"]["code"], code, "wrong detail for {code}");
            assert_eq!(
                wrapped["detail"]["message"], message,
                "wrong detail message for {code}"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[tokio::test]
    async fn fed_layer_busy_refusal_relays_as_itself() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"unused".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("fed-layer-busy");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 0);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx.recv().await.expect("fed busy refusal gets a terminal");
        assert_eq!(frame.kind, "error");
        assert_eq!(
            frame.body, br#"{"code":"fed_busy","message":"max_in_flight reached"}"#,
            "a fed-layer refusal must never pass through the module-error guard"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn malformed_module_error_body_is_fail_open_and_records_no_detail() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let module_error = br#"not-json"#;
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.to_vec(),
        )));
        let (store, dir) = temp_store("module-error-malformed");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("malformed body must not suppress the terminal")
            .expect("malformed body still gets a terminal");
        assert_eq!(frame.kind, "error");
        assert_eq!(frame.body, module_error);
        assert_eq!(audit_details(&dir, &effect(1)), vec![None]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn code_less_module_error_body_is_fail_open_and_records_no_detail() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let module_error = br#"{"message":"only a message"}"#;
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.to_vec(),
        )));
        let (store, dir) = temp_store("module-error-code-less");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("code-less body must not suppress the terminal")
            .expect("code-less body still gets a terminal");
        assert_eq!(frame.kind, "error");
        assert_eq!(frame.body, module_error);
        assert_eq!(audit_details(&dir, &effect(1)), vec![None]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn non_string_module_error_code_is_fail_open_and_records_no_detail() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let module_error = br#"{"code":42,"message":"not a code"}"#;
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.to_vec(),
        )));
        let (store, dir) = temp_store("module-error-non-string-code");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("non-string code must not suppress the terminal")
            .expect("non-string code still gets a terminal");
        assert_eq!(frame.kind, "error");
        assert_eq!(frame.body, module_error);
        assert_eq!(audit_details(&dir, &effect(1)), vec![None]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn overlong_module_error_code_is_truncated_in_audit() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let code = "x".repeat(AUDIT_DETAIL_MAX_BYTES + 17);
        let module_error = serde_json::json!({"code": code});
        let module_error = serde_json::to_vec(&module_error).unwrap();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.clone(),
        )));
        let (store, dir) = temp_store("module-error-long-code");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("long code must not suppress the terminal")
            .expect("long code still gets a terminal");
        assert_eq!(frame.kind, "error");
        assert_eq!(frame.body, module_error);
        assert_eq!(
            audit_details(&dir, &effect(1)),
            vec![Some("x".repeat(AUDIT_DETAIL_MAX_BYTES))]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn long_module_error_message_preserves_code_and_utf8_boundary() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let code = "c".repeat(AUDIT_DETAIL_CODE_MAX_BYTES + 17);
        let message_budget =
            AUDIT_DETAIL_MAX_BYTES - AUDIT_DETAIL_CODE_MAX_BYTES - AUDIT_DETAIL_SEPARATOR.len();
        let message = format!(
            "{}é{}",
            "m".repeat(message_budget - 1),
            "m".repeat(AUDIT_DETAIL_MAX_BYTES),
        );
        let module_error =
            serde_json::to_vec(&serde_json::json!({"code": code, "message": message})).unwrap();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.clone(),
        )));
        let (store, dir) = temp_store("module-error-long-message");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("long message must not suppress the terminal")
            .expect("long message still gets a terminal");
        assert_eq!(frame.kind, "error");
        assert_eq!(frame.body, module_error);
        assert_eq!(
            audit_details(&dir, &effect(1)),
            vec![Some(format!(
                "{}{}{}",
                "c".repeat(AUDIT_DETAIL_CODE_MAX_BYTES),
                AUDIT_DETAIL_SEPARATOR,
                "m".repeat(message_budget - 1),
            ))]
        );
        assert!(
            audit_details(&dir, &effect(1))[0]
                .as_ref()
                .expect("message detail")
                .len()
                <= AUDIT_DETAIL_MAX_BYTES
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn multibyte_module_error_code_truncates_at_utf8_boundary() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let code = format!("{}é", "x".repeat(AUDIT_DETAIL_MAX_BYTES - 1));
        assert_eq!(code.len(), AUDIT_DETAIL_MAX_BYTES + 1);
        let module_error = serde_json::to_vec(&serde_json::json!({"code": code})).unwrap();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.clone(),
        )));
        let (store, dir) = temp_store("module-error-multibyte-code");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("multibyte code must not suppress the terminal")
            .expect("multibyte code still gets a terminal");
        assert_eq!(
            audit_details(&dir, &effect(1)),
            vec![Some("x".repeat(AUDIT_DETAIL_MAX_BYTES - 1))]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn settled_audit_ignores_detail_for_non_module_outcome() {
        let (store, dir) = temp_store("settled-audit-detail-class");
        store
            .append_audit(&settled_audit_event(
                "fp",
                &effect(1),
                "stub",
                "stub_echo",
                ("response", Some("must-not-be-recorded")),
                1,
            ))
            .unwrap();
        assert_eq!(audit_details(&dir, &effect(1)), vec![None]);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Intact
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pre_dispatch_failure_is_sanitized() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Unavailable(
            "route.bind rejected: config_divergence at /Users/x/subc.jsonc".to_string(),
            None,
        )));
        let (store, dir) = temp_store("sanitize");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_target_unavailable");
        let text = String::from_utf8(frame.body.clone()).unwrap();
        assert!(
            !text.contains("config_divergence") && !text.contains("/Users"),
            "local detail leaked over the wire: {text}"
        );
        assert_eq!(audit_details(&dir, &effect(1)), vec![None]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn route_closed_unary_dispatch_is_reported_at_its_callsite() {
        let mark = crate::rdv_control::install_test_logger();
        let (consumer, mut daemon) =
            crate::subc::scripted_daemon::start_pin_capable("route-close-callsite", true).await;
        consumer.spawn_control_push_logger();
        let identity = subc_protocol::BindIdentity::new(
            "fed".to_string(),
            "route-close-callsite-test".to_string(),
        );
        let dispatch = Arc::new(crate::subc::PeerDispatch::new(consumer, identity));
        let module = "route-close-callsite-771902";
        let profile = profile_with_expose(&format!(
            r#"{{ "module": "{module}", "tool": "stub_echo" }}"#
        ));
        let peer = &profile.peers[0];
        let (store, dir) = temp_store("route-close-callsite");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut inbound = call(1, module, "stub_echo");
        inbound.authority_snapshot.static_expose = Arc::from([ExposeEntry::Tool {
            module: module.to_string(),
            tool: "stub_echo".to_string(),
        }]);
        fwd.on_call(peer, inbound).await;
        let request = daemon.next_of(subc_protocol::FrameType::Request).await;
        assert_eq!(
            request.header.channel,
            crate::subc::scripted_daemon::FIRST_ROUTE_CHANNEL
        );

        let marker = "route-close-callsite-warning-771902";
        let closed = json!({
            "abandoned": 0,
            "channels": [request.header.channel],
            "drained": false,
            "module_id": module,
            "op": "route.closed",
            "reason": "restart",
            "terminal": false,
            "test_marker": marker
        });
        daemon.send(crate::subc::scripted_daemon::reply(
            subc_protocol::FrameType::Push,
            0,
            0,
            0,
            serde_json::to_vec(&closed).unwrap(),
        ));
        let close_record = tokio::time::timeout(TERMINAL_HANG_GUARD, async {
            loop {
                if let Some(record) = crate::rdv_control::test_records_since(mark)
                    .into_iter()
                    .find(|record| record.target == "subc" && record.message.contains(marker))
                {
                    break record;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the route.closed notice is logged while the call is pending");
        assert_eq!(close_record.level, tracing::Level::INFO);
        assert!(rx.try_recv().is_err(), "the call has not ended yet");

        daemon.send(crate::subc::scripted_daemon::reply(
            subc_protocol::FrameType::Goodbye,
            request.header.channel,
            request.header.epoch,
            0,
            Vec::new(),
        ));
        let terminal = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
            .await
            .expect("the route-close outcome reaches the peer")
            .expect("the forwarder writes one terminal");
        assert_eq!(error_code(&terminal), FED_DISPATCH_AMBIGUOUS);
        let audit = audit_records(&dir, &effect(1));
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].0, "allowed");
        assert_eq!(audit[0].1.as_deref(), Some(FED_DISPATCH_AMBIGUOUS));

        let records = crate::rdv_control::test_records_since(mark);
        let warning = records
            .iter()
            .find(|record| {
                record.target == "forwarder"
                    && record.message.starts_with(&format!(
                        "it is unknown whether a module ran a call module_name={module}"
                    ))
            })
            .expect("the route-close loss is reported at the dispatch site");
        assert_eq!(warning.level, tracing::Level::WARN);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn ledgered_dispatch_unavailable_is_non_settling_ambiguous() {
        assert_ledgered_dispatch_failure_is_ambiguous(
            "ledger-unavailable",
            DispatchOutcome::Unavailable("stale route before send".to_string(), None),
        )
        .await;
    }

    fn warming_hint() -> HostRefusalHint {
        HostRefusalHint {
            host_refusal: HostRefusalCode::ModuleWarming,
            host_reason: Some(HostRefusalReason::RequiredCapabilityUnprovided),
        }
    }

    /// The hint is advice for what a user is told, never a disposition: a
    /// ledgered effect whose dispatch was refused still gets the §8.8
    /// advisory, and the hint is dropped with it.
    #[tokio::test]
    async fn ledgered_dispatch_unavailable_with_a_host_hint_is_still_ambiguous() {
        assert_ledgered_dispatch_failure_is_ambiguous(
            "ledger-unavailable-hint",
            DispatchOutcome::Unavailable(
                "route.open refused: module_warming".to_string(),
                Some(warming_hint()),
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn unledgered_unavailable_with_a_host_hint_carries_it_as_detail() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Unavailable(
            "route.open refused: module_warming".to_string(),
            Some(warming_hint()),
        )));
        let (store, dir) = temp_store("unavailable-hint");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.kind, "error");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap(),
            json!({
                "code": "fed_target_unavailable",
                "message": "target module is unavailable",
                "detail": {
                    "host_refusal": "module_warming",
                    "host_reason": "required_capability_unprovided",
                },
            })
        );
        let records = audit_records(&dir, &effect(1));
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, "allowed");
        assert_eq!(records[0].1.as_deref(), Some("fed_target_unavailable"));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Without a hint the body is exactly what it was before hints existed, so
    /// a peer that predates them sees no change. Asserted against a literal
    /// rather than a rebuilt body, which would drift along with the builder.
    #[tokio::test]
    async fn unledgered_unavailable_without_a_hint_is_byte_identical_to_the_plain_body() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Unavailable(
            "connection to the daemon dropped".to_string(),
            None,
        )));
        let (store, dir) = temp_store("unavailable-no-hint");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(
            String::from_utf8(frame.body).unwrap(),
            r#"{"code":"fed_target_unavailable","message":"target module is unavailable"}"#
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Cases for the host-refusal vector: a name, the daemon's route.open
    /// refusal (absent for a failure that is not a refusal), and strings from
    /// that refusal that must not reach the wire.
    fn host_refusal_vector_cases() -> Vec<(
        &'static str,
        Option<subc_protocol::ErrorBody>,
        Vec<&'static str>,
    )> {
        vec![
            (
                "warming_required_capability_unprovided",
                Some(subc_protocol::ErrorBody {
                    code: "module_warming".to_string(),
                    message: "module secret-vault is waiting on /Users/alice/.config/vault.sock"
                        .to_string(),
                    detail: Some(json!({
                        "reason": "required_capability_unprovided",
                        "capability": "acme.private_vault_v7",
                    })),
                }),
                vec![
                    "acme.private_vault_v7",
                    "/Users/alice/.config/vault.sock",
                    "secret-vault",
                    "capability\"",
                ],
            ),
            (
                "warming_unknown_reason",
                Some(subc_protocol::ErrorBody {
                    code: "module_warming".to_string(),
                    message: "warming".to_string(),
                    detail: Some(json!({ "reason": "some_future_reason" })),
                }),
                vec!["some_future_reason"],
            ),
            ("not_a_route_open_refusal", None, Vec::new()),
        ]
    }

    fn generated_host_refusal_vectors() -> Vec<serde_json::Value> {
        host_refusal_vector_cases()
            .into_iter()
            .map(|(name, refusal, absent)| {
                let hint = refusal.as_ref().and_then(crate::subc::host_refusal_hint);
                let frame = match dispatch_outcome_to_frame(
                    &effect(1),
                    "stub",
                    DispatchOutcome::Unavailable(name.to_string(), hint),
                    false,
                ) {
                    DispatchFrame::Terminal { frame, .. } => frame,
                    DispatchFrame::Ambiguous | DispatchFrame::NotDispatched { .. } => {
                        panic!("unledgered unavailable must be terminal")
                    }
                };
                json!({
                    "name": name,
                    "route_open_refusal": refusal,
                    "absent": absent,
                    "terminal": {
                        "kind": frame.kind,
                        "body": serde_json::from_slice::<serde_json::Value>(&frame.body)
                            .expect("generated terminal must be JSON"),
                    },
                })
            })
            .collect()
    }

    #[test]
    fn host_refusal_vector_matches_production_relay() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/fed-wire/host-refusal-hint.jsonl"),
        )
        .expect("fed-wire host-refusal hint vector must be present");
        let vectors: Vec<serde_json::Value> = raw
            .lines()
            .filter(|line| !line.trim_start().starts_with("//") && !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("host-refusal vector must parse"))
            .collect();
        assert_eq!(
            vectors.len(),
            3,
            "vector count is pinned so a truncated file fails loudly"
        );
        assert_eq!(vectors, generated_host_refusal_vectors());
        for vector in &vectors {
            let body = serde_json::to_string(&vector["terminal"]["body"]).unwrap();
            for absent in vector["absent"].as_array().unwrap() {
                let absent = absent.as_str().unwrap();
                assert!(
                    !body.contains(absent),
                    "{}: {absent:?} crossed the wire: {body}",
                    vector["name"]
                );
            }
        }
    }

    #[tokio::test]
    async fn ledgered_dispatch_internal_is_non_settling_ambiguous() {
        assert_ledgered_dispatch_failure_is_ambiguous(
            "ledger-internal",
            DispatchOutcome::Internal("federation dispatch failed".to_string()),
        )
        .await;
    }

    #[tokio::test]
    async fn ledger_admission_write_failure_is_sanitized() {
        const STORE_DETAIL: &str = "underlying-ledger-secret-/private/store.db";

        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("sanitize-ledger-admission");
        rusqlite::Connection::open(dir.join("store.db"))
            .unwrap()
            .execute_batch(&format!(
                "CREATE TRIGGER fail_ledger_admission \
                 BEFORE INSERT ON dedup_ledger \
                 BEGIN SELECT RAISE(FAIL, '{STORE_DETAIL}'); END;"
            ))
            .unwrap();
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let frame = recv_frame(
            &mut rx,
            "the fed_internal refusal of the failed ledger admission",
        )
        .await;
        assert_eq!(error_code(&frame), "fed_internal");
        assert_eq!(error_message(&frame), INTERNAL_WIRE_MESSAGE);
        assert!(!String::from_utf8_lossy(&frame.body).contains(STORE_DETAIL));
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn ledger_admission_decision_failure_is_sanitized() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("sanitize-ledger-decision");
        let (tx, mut rx) = mpsc::channel(1);
        let fwd = Forwarder::new(
            Arc::clone(&dispatch),
            Arc::new(RefusingAdmission),
            store,
            "fp".to_string(),
            4,
            Duration::from_secs(1),
            true,
            u64::MAX,
            tx,
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_internal");
        assert_eq!(error_message(&frame), INTERNAL_WIRE_MESSAGE);
        assert!(!String::from_utf8_lossy(&frame.body).contains("/private"));
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn bad_call_bodies_are_refused_before_dispatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("bad-call");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        for (seq, body) in [
            (1u64, br#"{"arguments":{}}"#.to_vec()),         // no name
            (2, br#"{"name":42,"arguments":{}}"#.to_vec()),  // non-string name
            (3, br#"{"name":"x","arguments":[]}"#.to_vec()), // non-object args
            (4, br#"{"name":"x","name":"y","arguments":{}}"#.to_vec()), // duplicate key
            (5, b"not json".to_vec()),
            // A peer may not choose the provider's preset (fed-wire §8.3).
            (
                6,
                br#"{"name":"stub_echo","arguments":{},"preset":"head"}"#.to_vec(),
            ),
        ] {
            let mut c = call(seq, "stub", "stub_echo");
            c.body = body;
            fwd.on_call(peer, c).await;
            let frame = rx.recv().await.unwrap();
            assert_eq!(error_code(&frame), "fed_bad_call", "seq {seq}");
        }
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn federated_claim_regression_pending_mutation_replay_compares_claim_before_schema() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"executed".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("pending-claim-mismatch");
        let policy: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            100,
            100_000,
            EffectRegistry::new(),
        ));
        let (parked, entered, release) = ParkBeforeLedgerAdmission::new(policy);
        let (out, mut rx) = mpsc::channel(64);
        let fwd = Arc::new(Forwarder::new(
            Arc::clone(&dispatch),
            Arc::new(parked),
            Arc::clone(&store),
            "fp".into(),
            4,
            Duration::from_secs(30),
            true,
            4096,
            out,
        ));
        let mut original = effects_call(1, "stub", "stub_echo", true);
        original.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
        original.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage"}));
        let work = tokio::spawn({
            let fwd = Arc::clone(&fwd);
            let peer = peer.clone();
            let original = original.clone();
            async move { fwd.on_call(&peer, original).await }
        });
        wait_for_test_signal(entered, "ledger admission did not reach the pending window").await;
        let mut codes = Vec::new();
        for claim in [
            None,
            Some(json!({"kind":"agent","agent_id":"other"})),
            Some(json!({"kind":"unknown"})),
        ] {
            let mut replay = original.clone();
            replay.mutating = Some(false);
            replay.on_behalf_of = claim;
            fwd.on_call(peer, replay).await;
            codes.push(error_code(
                &recv_frame(&mut rx, "pending claim mismatch").await,
            ));
        }
        release.send(()).unwrap();
        work.await.unwrap();
        assert_eq!(
            recv_frame(&mut rx, "original mutation response").await.body,
            b"executed"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            codes,
            vec!["fed_claim_mismatch"; 3],
            "a pending original can still execute, so changed claims must never answer not sent"
        );
        drop(fwd);
        drop(dispatch);
        drop(rx);
        // An admitted mutation can outlive its session to record its outcome.
        // Receiving its terminal doesn't join the task that sent it.
        tokio::time::timeout(Duration::from_secs(30), async {
            while Arc::strong_count(&store) != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("ledgered dispatch did not release its store references");
        remove_store_dir(store, dir).await;
    }

    #[tokio::test]
    async fn federated_claim_regression_failed_lookup_is_ambiguous_and_sanitized() {
        for panic_lookup in [false, true] {
            let profile = test_peer();
            let peer = &profile.peers[0];
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: b"must-not-run".to_vec(),
                binary: false,
            }));
            let (store, dir) = temp_store("claim-lookup-failure");
            let effect = effect(1);
            let original = json!({"kind":"agent","agent_id":"sage"});
            assert!(
                store
                    .ledger_admit_claim(
                        store.ledger_test_peer_key("fp").unwrap(),
                        "fp",
                        &effect,
                        1024,
                        100,
                        100_000,
                        0,
                        None,
                        &mut || true,
                        Some(&original)
                    )
                    .unwrap()
                    .committed
            );
            store
                .ledger_record("fp", &effect, "response", b"executed", false, 0)
                .unwrap();
            if panic_lookup {
                store
                    .fault_hooks()
                    .arm_callback(FaultPoint::BeforeLedgerClaimLookup, || {
                        panic!("private lookup detail")
                    });
            } else {
                store.fault_hooks().arm(FaultPoint::BeforeLedgerClaimLookup);
            }
            let (fwd, mut rx) = ledger_forwarder(
                Arc::clone(&dispatch),
                Arc::clone(&store),
                4,
                100,
                100_000,
                Duration::from_secs(30),
            );
            let mut replay = effects_call(1, "stub", "stub_echo", true);
            replay.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
            replay.on_behalf_of = Some(json!({"kind":"agent","agent_id":"other"}));
            fwd.on_call(peer, replay).await;
            let frame = recv_frame(&mut rx, "ambiguous classification failure").await;
            assert_eq!(error_code(&frame), "fed_dispatch_ambiguous");
            assert_eq!(
                serde_json::from_slice::<Value>(&frame.body).unwrap()["message"],
                INTERNAL_WIRE_MESSAGE
            );
            assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
            assert!(
                matches!(store.ledger_lookup("fp",&effect).unwrap(),crate::store::LedgerAnswer::Recorded {body,..} if body==b"executed")
            );
            drop(frame);
            drop(fwd);
            drop(dispatch);
            drop(rx);
            remove_store_dir(store, dir).await;
        }
    }

    struct BusyClaimPlacement {
        inner: Arc<FakeDispatch>,
        preparations: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LocalDispatch for BusyClaimPlacement {
        #[allow(clippy::too_many_arguments)]
        async fn prepare_claim(
            &self,
            _module: &str,
            _surface: CallSurfaceKind,
            _claim: Option<&serde_json::Value>,
            _origin: Option<&serde_json::Value>,
            _max_claims: usize,
            _module_window: usize,
            _target_pin: Option<&RouteTargetPin>,
        ) -> Result<PreparedDispatch, &'static str> {
            self.preparations.fetch_add(1, Ordering::SeqCst);
            Err("fed_busy")
        }

        async fn call(
            &self,
            effect: &EffectRef,
            module: &str,
            surface: CallSurfaceKind,
            body: Vec<u8>,
            framed: bool,
        ) -> DispatchOutcome {
            self.inner.call(effect, module, surface, body, framed).await
        }

        async fn cancel(&self, effect: &EffectRef) {
            self.inner.cancel(effect).await;
        }
    }

    #[tokio::test]
    async fn claimless_calls_skip_claim_placement_and_keep_ledger_quota_precedence() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        for (quota, expected) in [(0, "fed_ledger_full"), (100, "response")] {
            let inner = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: b"ok".to_vec(),
                binary: false,
            }));
            let dispatch = Arc::new(BusyClaimPlacement {
                inner: Arc::clone(&inner),
                preparations: AtomicUsize::new(0),
            });
            let (store, dir) = temp_store("claimless-placement-quota");
            let store_closed = Arc::downgrade(&store);
            let (fwd, mut rx) = ledger_forwarder(
                Arc::clone(&dispatch),
                store,
                4,
                quota,
                100_000,
                Duration::from_secs(30),
            );
            fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
                .await;
            let frame = recv_frame(&mut rx, "claimless quota or response").await;
            if quota == 0 {
                assert_eq!(error_code(&frame), expected);
            } else {
                assert_eq!(frame.kind, expected);
            }
            assert_eq!(
                dispatch.preparations.load(Ordering::SeqCst),
                0,
                "claim placement must not affect claimless calls"
            );
            assert_eq!(inner.calls.load(Ordering::SeqCst), usize::from(quota != 0));
            let mut claimed = effects_call(2, "stub", "stub_echo", true);
            claimed.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
            claimed.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage"}));
            fwd.on_call(peer, claimed).await;
            assert_eq!(
                error_code(&recv_frame(&mut rx, "claimed placement refusal").await),
                "fed_busy"
            );
            assert_eq!(dispatch.preparations.load(Ordering::SeqCst), 1);
            drop(frame);
            drop(fwd);
            drop(dispatch);
            drop(inner);
            drop(rx);
            remove_closed_store_dir(store_closed, dir).await;
        }
    }

    /// Claim placement whose daemon work never finishes.
    struct ParkedClaimPlacement {
        inner: Arc<FakeDispatch>,
        preparations: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LocalDispatch for ParkedClaimPlacement {
        #[allow(clippy::too_many_arguments)]
        async fn prepare_claim(
            &self,
            _module: &str,
            _surface: CallSurfaceKind,
            _claim: Option<&serde_json::Value>,
            _origin: Option<&serde_json::Value>,
            _max_claims: usize,
            _module_window: usize,
            _target_pin: Option<&RouteTargetPin>,
        ) -> Result<PreparedDispatch, &'static str> {
            self.preparations.fetch_add(1, Ordering::SeqCst);
            std::future::pending().await
        }

        async fn call(
            &self,
            effect: &EffectRef,
            module: &str,
            surface: CallSurfaceKind,
            body: Vec<u8>,
            framed: bool,
        ) -> DispatchOutcome {
            self.inner.call(effect, module, surface, body, framed).await
        }

        async fn cancel(&self, effect: &EffectRef) {
            self.inner.cancel(effect).await;
        }
    }

    struct RefusedPlacementGate {
        started: Semaphore,
        release: Semaphore,
        refusal: &'static str,
    }

    #[async_trait::async_trait]
    impl LocalDispatch for RefusedPlacementGate {
        #[allow(clippy::too_many_arguments)]
        async fn prepare_claim(
            &self,
            _module: &str,
            _surface: CallSurfaceKind,
            _claim: Option<&Value>,
            _origin: Option<&Value>,
            _max_claims: usize,
            _module_window: usize,
            _target_pin: Option<&RouteTargetPin>,
        ) -> Result<PreparedDispatch, &'static str> {
            self.started.add_permits(1);
            self.release.acquire().await.unwrap().forget();
            Err(self.refusal)
        }

        async fn call(
            &self,
            _effect: &EffectRef,
            _module: &str,
            _surface: CallSurfaceKind,
            _body: Vec<u8>,
            _framed: bool,
        ) -> DispatchOutcome {
            panic!("a duplicate effect cannot reach dispatch")
        }

        async fn cancel(&self, _effect: &EffectRef) {}
    }

    #[tokio::test]
    async fn stale_placement_refusals_replay_the_original_effect_instead_of_proving_never_ran() {
        for refusal in ["fed_busy", "fed_claim_unsupported"] {
            let profile = Arc::new(test_peer());
            let (store, dir) = temp_store(refusal);
            let admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                EffectRegistry::new(),
            ));
            let budget = ExecutionBudget::new(4);
            let dispatch = Arc::new(RefusedPlacementGate {
                started: Semaphore::new(0),
                release: Semaphore::new(0),
                refusal,
            });
            let (old_tx, mut old_rx) = mpsc::channel(4);
            let (new_tx, _new_rx) = mpsc::channel(4);
            let old = Forwarder::with_execution_budget(
                Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                    body: b"recorded".to_vec(),
                    binary: false,
                })),
                Arc::clone(&admission),
                Arc::clone(&store),
                "fp".into(),
                Arc::clone(&budget),
                Duration::from_secs(30),
                true,
                4096,
                old_tx,
            );
            let replacement = Arc::new(Forwarder::with_execution_budget(
                Arc::clone(&dispatch),
                admission,
                Arc::clone(&store),
                "fp".into(),
                budget,
                Duration::from_secs(30),
                true,
                4096,
                new_tx,
            ));
            let mut effect = effects_call(1, "stub", "stub_echo", true);
            effect.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
            effect.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage"}));
            let copy = tokio::spawn({
                let effect = effect.clone();
                let replacement = Arc::clone(&replacement);
                let profile = Arc::clone(&profile);
                async move {
                    replacement
                        .on_session_call(&profile.peers[0], effect)
                        .await
                        .unwrap()
                }
            });
            tokio::time::timeout(TEST_EVENT_DEADLINE, dispatch.started.acquire())
                .await
                .unwrap()
                .unwrap()
                .forget();
            old.on_call(&profile.peers[0], effect).await;
            assert_eq!(
                recv_frame(&mut old_rx, "original ledger response")
                    .await
                    .body,
                b"recorded"
            );
            dispatch.release.add_permits(1);
            let terminal = copy.await.unwrap();
            assert_eq!(
                terminal.kind, "response",
                "must not return a stale {refusal} after the original ran"
            );
            assert_eq!(terminal.body, b"recorded");
            drop_forwarder_test_store(store, dir, (old, replacement)).await;
        }
    }

    /// A placement refusal says the call never ran. When a ledgered copy of
    /// the effect is still being admitted on another session, that copy may
    /// yet run, so the refusal becomes an outcome-unknown answer the peer
    /// settles through reconciliation.
    #[tokio::test]
    async fn placement_refusal_while_another_copy_is_admitting_is_outcome_unknown() {
        let profile = Arc::new(test_peer());
        let (store, dir) = temp_store("placement-refusal-pending-copy");
        let admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (pending, parked, resume) = ParkBeforeLedgerAdmission::new(Arc::clone(&admission));
        let budget = ExecutionBudget::new(4);
        let (old_tx, mut old_rx) = mpsc::channel(4);
        let (new_tx, _new_rx) = mpsc::channel(4);
        let old = Arc::new(Forwarder::with_execution_budget(
            Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: b"ran".to_vec(),
                binary: false,
            })),
            Arc::new(pending),
            Arc::clone(&store),
            "fp".into(),
            Arc::clone(&budget),
            Duration::from_secs(30),
            true,
            4096,
            old_tx,
        ));
        let replacement = Forwarder::with_execution_budget(
            Arc::new(RefusedPlacementGate {
                started: Semaphore::new(0),
                release: Semaphore::new(1),
                refusal: "fed_busy",
            }),
            admission,
            Arc::clone(&store),
            "fp".into(),
            budget,
            Duration::from_secs(30),
            true,
            4096,
            new_tx,
        );
        let mut effect = effects_call(1, "stub", "stub_echo", true);
        effect.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
        effect.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage"}));
        let original = tokio::spawn({
            let old = Arc::clone(&old);
            let profile = Arc::clone(&profile);
            let effect = effect.clone();
            async move { old.on_call(&profile.peers[0], effect).await }
        });
        wait_for_test_signal(parked, "the original owns its admission").await;
        let answer = replacement
            .on_session_call(&profile.peers[0], effect)
            .await
            .expect("the copy is answered inline");
        resume.send(()).unwrap();
        original.await.unwrap();
        assert_eq!(
            recv_frame(&mut old_rx, "the original still runs")
                .await
                .body,
            b"ran"
        );
        assert_eq!(error_code(&answer), "fed_dispatch_ambiguous");
        drop_forwarder_test_store(store, dir, (old, replacement)).await;
    }

    /// The session's frame loop awaits claim placement, so a placement that
    /// never finishes must not hold the loop for the call's whole deadline
    /// (300 s by default, up to an hour): no cancel or other call from that
    /// peer would be read meanwhile. Placement gets its own short budget and
    /// then refuses `fed_busy`, before any ledger row or dispatch, so the
    /// origin can settle the mutation as never sent.
    #[tokio::test(start_paused = true)]
    async fn stalled_claim_placement_refuses_busy_within_its_budget_and_frees_the_session() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let inner = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let dispatch = Arc::new(ParkedClaimPlacement {
            inner: Arc::clone(&inner),
            preparations: AtomicUsize::new(0),
        });
        let (store, dir) = temp_store("stalled-claim-placement");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            100,
            100_000,
            Duration::from_secs(30),
        );
        let mut claimed = effects_call(1, "stub", "stub_echo", true);
        claimed.deadline_ms = 300_000;
        claimed.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
        claimed.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage"}));
        let started = tokio::time::Instant::now();
        let frame = fwd
            .on_session_call_at(peer, claimed, started)
            .await
            .expect("a refused placement answers inline");
        assert_eq!(error_code(&frame), "fed_busy");
        assert!(
            started.elapsed() <= CLAIM_PLACEMENT_BUDGET,
            "placement held the frame loop for {:?}",
            started.elapsed()
        );
        assert_eq!(dispatch.preparations.load(Ordering::SeqCst), 1);
        assert_eq!(inner.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            },
            "a refused placement must leave no admitted row"
        );
        // The next frame from the same session is served.
        fwd.on_call(peer, effects_call(2, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the next call's response").await.kind,
            "response"
        );
        drop(fwd);
        drop(dispatch);
        drop(inner);
        drop(rx);
        remove_store_dir(store, dir).await;
    }

    /// A slow final-start fence (the phone-vault operations wait there for
    /// the vault fence and a store read) can outlast the call's deadline after
    /// the deadline was last checked. The call must then be refused before it
    /// starts: a pure call is never handed to the module, and a ledgered call
    /// writes no admitted row, so reconciliation can prove it never ran.
    #[tokio::test(start_paused = true)]
    async fn deadline_passing_in_final_start_refuses_before_dispatch_or_admission() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        for mutating in [false, true] {
            let dispatch = Arc::new(FakeDispatch::never());
            let (store, dir) = temp_store("final-start-deadline");
            let (fwd, mut rx) = ledger_forwarder(
                Arc::clone(&dispatch),
                Arc::clone(&store),
                4,
                100,
                100_000,
                Duration::from_secs(30),
            );
            let (entered, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release) = tokio::sync::oneshot::channel();
            fwd.install_final_start_wait(TestInlineOutputWait { entered, release });
            let call = effects_call(1, "stub", "stub_echo", mutating);
            let deadline = Duration::from_millis(call.deadline_ms);
            {
                let serving = fwd.on_call(peer, call);
                tokio::pin!(serving);
                tokio::select! {
                    () = &mut serving => panic!("the call finished without reaching final start"),
                    entered = entered_rx => entered.expect("final start is entered"),
                }
                tokio::time::advance(deadline + Duration::from_millis(1)).await;
                release_tx.send(()).unwrap();
                serving.await;
            }
            let frame = recv_frame(&mut rx, "the deadline refusal").await;
            assert_eq!(error_code(&frame), "fed_deadline", "mutating={mutating}");
            assert_eq!(
                dispatch.calls.load(Ordering::SeqCst),
                0,
                "mutating={mutating}"
            );
            assert_eq!(
                dispatch.cancels.load(Ordering::SeqCst),
                0,
                "an expired call must not be started and then cancelled; mutating={mutating}"
            );
            assert_eq!(
                store.ledger_lookup("fp", &effect(1)).unwrap(),
                LedgerAnswer::NotFound {
                    ledger_complete: true,
                },
                "an expired call must leave no admitted row; mutating={mutating}"
            );
            drop(fwd);
            drop(rx);
            remove_store_dir(store, dir).await;
        }
    }

    #[tokio::test]
    async fn claims_new_malformed_computer_claim_is_bad_call_and_next_call_runs() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("claim-schema-admission");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            100,
            100_000,
            Duration::from_secs(30),
        );
        let mut bad = effects_call(1, "stub", "stub_echo", true);
        bad.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
        bad.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage","unexpected":true}));
        fwd.on_call(peer, bad.clone()).await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "invalid claim refusal").await),
            "fed_bad_call"
        );
        assert_eq!(
            store.ledger_lookup("fp", &bad.effect).unwrap(),
            crate::store::LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        let mut good = bad;
        good.effect.seq = 2;
        good.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage"}));
        fwd.on_call(peer, good).await;
        assert_eq!(
            recv_frame(&mut rx, "valid claim response").await.kind,
            "response"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        drop(fwd);
        drop(dispatch);
        drop(rx);
        remove_store_dir(store, dir).await;
    }

    #[tokio::test]
    async fn claims_recorded_replay_precedes_changed_claim_schema_body_and_exposure_checks() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"executed".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("claim-replay-order");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            100,
            100_000,
            Duration::from_secs(30),
        );
        let mut call = effects_call(1, "stub", "stub_echo", true);
        call.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
        call.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage","agent_name":"Sage"}));
        fwd.on_call(peer, call.clone()).await;
        assert_eq!(
            recv_frame(&mut rx, "executed mutation").await.body,
            b"executed"
        );
        for incoming in [
            None,
            Some(json!({"kind":"unknown","malformed":true})),
            Some(json!({"kind":"agent","agent_id":"other"})),
        ] {
            let mut replay = call.clone();
            replay.on_behalf_of = incoming;
            replay.body = b"not JSON".to_vec();
            replay.module = "not-exposed".into();
            replay.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Phone);
            fwd.on_call(peer, replay).await;
            assert_eq!(
                error_code(&recv_frame(&mut rx, "claim mismatch replay").await),
                "fed_claim_mismatch"
            );
        }
        call.on_behalf_of = Some(json!({"kind":"agent","agent_id":"sage","agent_name":"Renamed"}));
        call.body = b"not JSON".to_vec();
        fwd.on_call(peer, call).await;
        assert_eq!(
            recv_frame(&mut rx, "name-only changed replay").await.body,
            b"executed"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        drop(fwd);
        drop(dispatch);
        drop(rx);
        remove_store_dir(store, dir).await;
    }

    #[tokio::test]
    async fn call_origin_changed_or_missing_on_replay_is_a_claim_mismatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        for mutating in [false, true] {
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: b"executed".to_vec(),
                binary: false,
            }));
            let (store, dir) = temp_store("call-origin-replay");
            let store_closed = Arc::downgrade(&store);
            let (fwd, mut rx) = ledger_forwarder(
                Arc::clone(&dispatch),
                store,
                4,
                100,
                100_000,
                Duration::from_secs(30),
            );
            let mut call = effects_call(1, "stub", "stub_echo", mutating);
            call.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Computer);
            call.peer_call_origin_v1 = true;
            call.origin = Some(json!({"principal":"direct"}));
            fwd.on_call(peer, call.clone()).await;
            assert_eq!(
                recv_frame(&mut rx, "first response").await.body,
                b"executed"
            );
            for origin in [
                None,
                Some(json!({"principal":"reserved:source"})),
                Some(Value::Null),
            ] {
                let mut replay = call.clone();
                replay.origin = origin;
                fwd.on_call(peer, replay).await;
                assert_eq!(
                    error_code(&recv_frame(&mut rx, "replay with changed origin").await),
                    "fed_claim_mismatch"
                );
            }
            fwd.on_call(peer, call).await;
            let replay = recv_frame(&mut rx, "replay with original origin").await;
            if mutating {
                assert_eq!(replay.body, b"executed");
            } else {
                assert_eq!(error_code(&replay), "fed_duplicate_effect");
            }
            assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
            drop(fwd);
            remove_closed_store_dir(store_closed, dir).await;
        }
    }

    #[tokio::test]
    async fn call_origin_rejects_non_computers_and_unnegotiated_or_malformed_facts() {
        use crate::roster::DeviceClass;
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("call-origin-invalid");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            100,
            100_000,
            Duration::from_secs(30),
        );
        let direct = json!({"principal":"direct"});
        for (class, negotiated, origin) in [
            (Some(DeviceClass::Phone), true, direct.clone()),
            (Some(DeviceClass::Sim), true, direct.clone()),
            (Some(DeviceClass::App), true, direct.clone()),
            (None, true, direct.clone()),
            (Some(DeviceClass::Computer), false, direct.clone()),
            (Some(DeviceClass::Computer), true, Value::Null),
        ] {
            let mut call = effects_call(1, "stub", "stub_echo", true);
            call.authority_snapshot.device_class = class;
            call.peer_call_origin_v1 = negotiated;
            call.origin = Some(origin);
            fwd.on_call(peer, call.clone()).await;
            assert_eq!(
                error_code(&recv_frame(&mut rx, "origin admission refusal").await),
                "fed_bad_call",
                "{class:?}"
            );
            assert_eq!(
                store.ledger_lookup("fp", &call.effect).unwrap(),
                crate::store::LedgerAnswer::NotFound {
                    ledger_complete: true
                }
            );
        }
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        let mut good = effects_call(1, "stub", "stub_echo", true);
        good.authority_snapshot.device_class = Some(DeviceClass::Computer);
        good.peer_call_origin_v1 = true;
        good.origin = Some(direct);
        fwd.on_call(peer, good).await;
        assert_eq!(
            recv_frame(&mut rx, "valid origin response").await.body,
            b"ok"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        drop(fwd);
        remove_store_dir(store, dir).await;
    }

    #[tokio::test]
    async fn unknown_surface_is_refused_and_the_next_call_still_dispatches() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("unknown-surface");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut bad = call(1, "stub", "stub_echo");
        bad.surface = CallSurface::Unknown("future-surface".to_string());
        fwd.on_call(peer, bad).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_bad_call");

        fwd.on_call(peer, call(2, "stub", "stub_echo")).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.kind, "response");
        assert_eq!(frame.body, b"ok");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn management_surface_requires_mgmt_v1() {
        let profile = profile_with_expose(r#"{ "module": "quota", "operation": "usage.get" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("mgmt-gate");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut inbound = management_call_with_boot_snapshot(peer, 1, "quota", "usage.get");
        inbound.peer_mgmt_v1 = false;
        fwd.on_call(peer, inbound).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_bad_call");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn management_surface_canonicalizes_unknown_fields_and_dispatches_on_the_operation_axis()
    {
        let profile = profile_with_expose(r#"{ "module": "quota", "operation": "usage.get" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Unavailable(
            "management dispatch lands in slice C".to_string(),
            None,
        )));
        let (store, dir) = temp_store("mgmt-allow");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut inbound = management_call_with_boot_snapshot(peer, 1, "quota", "usage.get");
        inbound.body =
            br#"{"method":"usage.get","params":{"scope":"self"},"future_field":{"nested":true}}"#
                .to_vec();
        fwd.on_call(peer, inbound).await;

        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_target_unavailable");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);

        let observed = dispatch.observed();
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].0, "quota");
        assert_eq!(observed[0].1, CallSurfaceKind::Management);
        let doc: serde_json::Value = serde_json::from_slice(&observed[0].2).unwrap();
        assert_eq!(doc["future_field"], json!({ "nested": true }));
        assert_eq!(doc["params"], json!({ "scope": "self" }));
        std::fs::remove_dir_all(&dir).ok();
    }

    fn management_call_with_boot_snapshot(
        peer: &Peer,
        seq: u64,
        module: &str,
        name: &str,
    ) -> InboundCall {
        let mut request = management_call(seq, module, name);
        request.authority_snapshot.static_expose = peer.expose.clone().into();
        request
    }

    #[tokio::test]
    async fn federated_identity_read_is_refused_even_when_exposed() {
        let profile = profile_with_expose(&format!(
            r#"{{ "module": "callosum", "operation": "{}" }}"#,
            crate::IDENTITY_READ_OPERATION
        ));
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("never-federate-identity-read");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(peer, 1, "callosum", crate::IDENTITY_READ_OPERATION),
        )
        .await;

        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn federated_account_read_is_refused_even_when_exposed() {
        let profile = profile_with_expose(&format!(
            r#"{{ "module": "callosum", "operation": "{}" }}"#,
            crate::ACCOUNT_READ_OPERATION
        ));
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("never-federate-account-read");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(peer, 1, "callosum", crate::ACCOUNT_READ_OPERATION),
        )
        .await;

        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn federated_push_device_read_is_refused_even_when_exposed() {
        let profile = profile_with_expose(&format!(
            r#"{{ "module": "callosum", "operation": "{}" }}"#,
            crate::PUSH_DEVICE_READ_OPERATION
        ));
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("never-federate-push-device-read");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(
                peer,
                1,
                "callosum",
                crate::PUSH_DEVICE_READ_OPERATION,
            ),
        )
        .await;

        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn federated_push_targets_read_is_refused_even_when_exposed() {
        let profile = profile_with_expose(&format!(
            r#"{{ "module": "callosum", "operation": "{}" }}"#,
            crate::PUSH_TARGETS_READ_OPERATION
        ));
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("never-federate-push-targets-read");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(
                peer,
                1,
                "callosum",
                crate::PUSH_TARGETS_READ_OPERATION,
            ),
        )
        .await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn federated_paired_devices_read_is_refused_even_when_exposed() {
        let profile = profile_with_expose(&format!(
            r#"{{ "module": "callosum", "operation": "{}" }}"#,
            crate::PAIRED_DEVICES_READ_OPERATION
        ));
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("never-federate-paired-devices-read");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(
                peer,
                1,
                "callosum",
                crate::PAIRED_DEVICES_READ_OPERATION,
            ),
        )
        .await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn federated_devices_read_and_watch_are_refused_even_when_exposed() {
        for op in [
            crate::PAIRED_DEVICES_WATCH_OPERATION,
            crate::PEER_KEYS_WATCH_OPERATION,
            crate::device_approvals::READ,
            crate::device_approvals::ANSWER,
            crate::DEVICES_READ_OPERATION,
            crate::DEVICE_NAMES_OPERATION,
            crate::DEVICES_WATCH_OPERATION,
            crate::computers_read::OPERATION,
            crate::local_approval_key::REGISTER,
            crate::local_approval_key::STATUS,
            crate::local_approval_key::REMOVE,
            crate::vault_approval_key::REGISTER,
            crate::vault_approval_key::REMOVE,
            crate::tap_key::LOCAL_REGISTER,
            crate::tap_key::LOCAL_STATUS,
        ] {
            let profile = profile_with_expose(&format!(
                r#"{{ "module": "callosum", "operation": "{op}" }}"#
            ));
            let peer = &profile.peers[0];
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: vec![],
                binary: false,
            }));
            let (store, dir) = temp_store("never-federate-devices-read");
            let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
            fwd.on_call(
                peer,
                management_call_with_boot_snapshot(peer, 1, "callosum", op),
            )
            .await;
            assert_eq!(
                error_code(&rx.recv().await.unwrap()),
                "fed_not_exposed",
                "{op}"
            );
            assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[tokio::test]
    async fn federated_pairing_qr_operations_are_refused_even_when_exposed() {
        for op in [
            crate::PAIRING_QR_OPEN_OPERATION,
            crate::PAIRING_QR_WATCH_OPERATION,
            crate::PAIRING_QR_CONFIRM_OPERATION,
            crate::PAIRING_QR_CANCEL_OPERATION,
        ] {
            let profile = profile_with_expose(&format!(
                r#"{{ "module": "callosum", "operation": "{op}" }}"#
            ));
            let peer = &profile.peers[0];
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: vec![],
                binary: false,
            }));
            let (store, dir) = temp_store("never-federate-pairing-qr");
            let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), store, 4);
            fwd.on_call(
                peer,
                management_call_with_boot_snapshot(peer, 1, "callosum", op),
            )
            .await;
            assert_eq!(
                error_code(&rx.recv().await.unwrap()),
                "fed_not_exposed",
                "{op}"
            );
            assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[tokio::test]
    async fn federated_computer_pairing_operations_are_refused_even_when_exposed() {
        for op in [
            crate::SHARING_SET_OPERATION,
            crate::trust_management::SET_CLASS,
            crate::trust_management::SET_PROFILE,
            crate::trust_management::EXPOSE_EDIT,
            crate::PAIRING_CANDIDATES_READ_OPERATION,
            crate::UNPAIR_OPERATION,
            crate::PAIRING_COMPUTER_OPEN_OPERATION,
            crate::PAIRING_COMPUTER_WATCH_OPERATION,
            crate::PAIRING_COMPUTER_CONFIRM_OPERATION,
            crate::PAIRING_CANCEL_OPERATION,
        ] {
            let profile = profile_with_expose(&format!(
                r#"{{ "module": "callosum", "operation": "{op}" }}"#
            ));
            let peer = &profile.peers[0];
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: vec![],
                binary: false,
            }));
            let (store, dir) = temp_store("never-federate-computer-pairing");
            let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), store, 4);
            fwd.on_call(
                peer,
                management_call_with_boot_snapshot(peer, 1, "callosum", op),
            )
            .await;
            assert_eq!(
                error_code(&rx.recv().await.unwrap()),
                "fed_not_exposed",
                "{op}"
            );
            assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0, "{op}");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[tokio::test]
    async fn federated_push_submit_is_refused_even_when_exposed() {
        let profile = profile_with_expose(&format!(
            r#"{{ "module": "callosum", "operation": "{}" }}"#,
            crate::PUSH_SUBMIT_OPERATION
        ));
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("never-federate-push-submit");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(peer, 1, "callosum", crate::PUSH_SUBMIT_OPERATION),
        )
        .await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A remote peer can never ask this node for another machine's sealing
    /// keys, even when an operator's expose list names the operation.
    #[tokio::test]
    async fn federated_peer_keys_read_is_refused_even_when_exposed() {
        let profile = profile_with_expose(&format!(
            r#"{{ "module": "callosum", "operation": "{}" }}"#,
            PEER_KEYS_READ_OPERATION
        ));
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("never-federate-peer-keys-read");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(peer, 1, "callosum", PEER_KEYS_READ_OPERATION),
        )
        .await;

        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn never_federate_deny_list_keeps_other_exposed_management_operations_available() {
        let profile =
            profile_with_expose(r#"{ "module": "callosum", "operation": "callosum.health" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("never-federate-specific");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(peer, 1, "callosum", "callosum.health"),
        )
        .await;

        let _ = rx.recv().await.unwrap();
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unexposed_management_operation_is_refused_with_zero_dispatch_calls() {
        let profile = profile_with_expose(r#"{ "module": "quota", "operation": "usage.get" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("mgmt-refuse");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(
            peer,
            management_call_with_boot_snapshot(peer, 1, "quota", "usage.set"),
        )
        .await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn refusal_diagnostics_for_unexposed_forwarder_calls() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let peer_fp = peer.public_key.fingerprint();
        let name = fed_core::pairing::display_safe(&peer.name);
        let mark = crate::rdv_control::install_test_logger();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("refusal-operation-name");
        let (forwarder, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 1);
        let calls = [
            call(1, "stub", "private_tool"),
            management_call(2, "stub", "private_op"),
        ];
        for call in calls {
            let expected = if call.effect.seq == 1 {
                "private_tool"
            } else {
                "private_op"
            };
            forwarder.on_call(peer, call).await;
            assert_eq!(
                error_code(&recv_frame(&mut rx, "exposure refusal").await),
                "fed_not_exposed"
            );
            let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
            let (tool, detail): (String, Option<String>) = conn
                .query_row(
                    "SELECT tool, detail FROM fed_audit WHERE seq = ?1",
                    [if expected == "private_tool" { 1 } else { 2 }],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                tool, expected,
                "refusal audit must retain canonical operation name"
            );
            assert_eq!(detail.as_deref(), Some(r#"{"code":"fed_not_exposed"}"#));
        }
        let lines: Vec<_> = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|line| line.target == "forwarder" && line.message.contains(&peer_fp))
            .map(|line| {
                assert_eq!(line.level, tracing::Level::INFO);
                line.message
            })
            .collect();
        assert_eq!(
            lines,
            ["private_tool", "private_op"].map(|op| format!(
                "refused a call from a peer peer_id={peer_fp} name={name} module_name=stub operation={op} code=fed_not_exposed"
            ))
        );
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Intact
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn authority_static_exposure_overrides_disagreeing_boot_peer_at_both_gates() {
        let configured = test_peer();
        let empty = profile_with_expose("");
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("snapshot-static-gates");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut module_denied = call(1, "stub", "stub_echo");
        module_denied.authority_snapshot.static_expose = Arc::from([]);
        fwd.on_call(&configured.peers[0], module_denied).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_unknown_module");

        let mut surface_denied = call(2, "stub", "stub_echo");
        surface_denied.authority_snapshot.static_expose = Arc::from([ExposeEntry::Tool {
            module: "stub".into(),
            tool: "other".into(),
        }]);
        fwd.on_call(&configured.peers[0], surface_denied).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);

        fwd.on_call(&empty.peers[0], call(3, "stub", "stub_echo"))
            .await;
        let _ = rx.recv().await.expect("snapshot exposure reaches dispatch");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A module the peer holds a sharing approval for, whose switches are not
    /// known yet, answers "not ready" ahead of the refusals that would read as
    /// the switch being off, and dispatches nothing. Without the verdict the
    /// same calls get today's definite codes.
    #[tokio::test]
    async fn unavailable_sharing_refuses_not_ready_before_module_and_exposure_checks() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("sharing-not-ready");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
        let unavailable = Arc::new(std::collections::BTreeSet::from(["stub".to_string()]));
        let other_op = || -> Arc<[ExposeEntry]> {
            Arc::from([ExposeEntry::Operation {
                module: "stub".into(),
                operation: "other".into(),
            }])
        };

        // No exposure names the module, then exposure names it but not the
        // operation: unknown module and not exposed without the verdict.
        let mut seq = 0;
        let none: Arc<[ExposeEntry]> = Arc::from([]);
        for (static_expose, definite) in [
            (none, "fed_unknown_module"),
            (other_op(), "fed_not_exposed"),
        ] {
            for (verdict, expected) in [
                (Arc::clone(&unavailable), FED_NOT_READY),
                (Arc::default(), definite),
            ] {
                seq += 1;
                let mut request = management_call(seq, "stub", "private_op");
                request.authority_snapshot.static_expose = Arc::clone(&static_expose);
                request.authority_snapshot.unavailable_modules = verdict;
                fwd.on_call(peer, request).await;
                let frame = rx.recv().await.unwrap();
                assert_eq!(error_code(&frame), expected, "call {seq}");
            }
        }
        // An operation the peer is granted is still not dispatched while
        // the module's sharing is unknown.
        seq += 1;
        let mut granted = management_call(seq, "stub", "other");
        granted.authority_snapshot.static_expose = other_op();
        granted.authority_snapshot.unavailable_modules = Arc::clone(&unavailable);
        fwd.on_call(peer, granted).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), FED_NOT_READY);
        // The never-federate list keeps its own refusal.
        seq += 1;
        let mut local_only = management_call(seq, "stub", NEVER_FEDERATE_MANAGEMENT_OPERATIONS[0]);
        local_only.authority_snapshot.unavailable_modules = Arc::clone(&unavailable);
        fwd.on_call(peer, local_only).await;
        assert_ne!(error_code(&rx.recv().await.unwrap()), FED_NOT_READY);
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);

        // The final-start fence keeps the transient answer, but a route that
        // no longer permits the call stays a definite refusal.
        let message = "authority changed before dispatch";
        assert_eq!(
            fwd.final_start_refusal(
                FinalStartRefusal::plain(FED_NOT_READY),
                "stub",
                CallSurfaceKind::Management,
                "op",
                message
            ),
            (
                FinalStartRefusal::plain(FED_NOT_READY),
                MODULE_NOT_READY_MESSAGE
            )
        );
        assert_eq!(
            fwd.final_start_refusal(
                FinalStartRefusal::plain("fed_admission_fenced"),
                "stub",
                CallSurfaceKind::Management,
                "op",
                message
            ),
            (FinalStartRefusal::plain("fed_admission_fenced"), message)
        );
        assert_eq!(
            fwd.final_start_refusal(
                FinalStartRefusal::plain(FED_NOT_READY),
                "claustrum",
                CallSurfaceKind::Management,
                "op",
                message
            ),
            (FinalStartRefusal::plain("fed_not_exposed"), message)
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn cross_axis_confusion_refuses_management_calls_with_tool_exposure_only() {
        let profile = profile_with_expose(r#"{ "module": "m", "tool": "x" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("axis-mgmt");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut request = management_call(1, "m", "x");
        request.authority_snapshot.static_expose = peer.expose.clone().into();
        fwd.on_call(peer, request).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn cross_axis_confusion_refuses_tool_calls_with_operation_exposure_only() {
        let profile = profile_with_expose(r#"{ "module": "m", "operation": "x" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("axis-tool");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut request = call(1, "m", "x");
        request.authority_snapshot.static_expose = peer.expose.clone().into();
        fwd.on_call(peer, request).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn shutdown_settles_in_flight_with_fed_shutdown() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response {
                body: vec![],
                binary: false,
            },
            Duration::from_secs(30),
        ));
        let (store, dir) = temp_store("shutdown");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        wait_for_dispatch_entry(&dispatch).await;
        fwd.shutdown();

        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_session_closed");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn recorded_hit_beats_expired_floor_and_replays_verbatim() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-recorded-floor");
        let recorded_body = br#"{  "answer" : true }"#.to_vec();
        let effect = effect(1);

        store
            .ledger_admit_typed(
                "fp",
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("fp", &effect, "response", &recorded_body, false, 0)
            .unwrap();
        store
            .ledger_meta_set(
                "fp",
                &effect.incarnation,
                &LedgerMeta {
                    high_water_seq: Some(1),
                    expired_floor_seq: Some(1),
                    confirmed_watermark_seq: Some(1),
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;

        let frame = recv_frame(&mut rx, "the replay of the recorded effect").await;
        assert_eq!(frame.kind, "response");
        assert_eq!(frame.body, recorded_body);
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn expired_floor_beats_fence_for_mutating_calls() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-expired");
        let effect = effect(3);

        store
            .ledger_admit_typed(
                "fp",
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("fp", &effect, "response", b"ok", false, 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("fp", &effect)
            .unwrap();
        store
            .ledger_prune("fp", &effect.incarnation, effect.seq, 0)
            .unwrap();

        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        fwd.on_call(peer, effects_call(3, "stub", "stub_echo", true))
            .await;

        let frame = recv_frame(&mut rx, "the fed_outcome_expired refusal").await;
        assert_eq!(error_code(&frame), "fed_outcome_expired");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn expired_mutating_effect_resent_as_pure_is_refused_without_dispatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-expired-pure");
        let expired_effect = effect(3);

        store
            .ledger_admit_typed(
                "fp",
                &expired_effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("fp", &expired_effect, "response", b"ok", false, 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("fp", &expired_effect)
            .unwrap();
        store
            .ledger_prune("fp", &expired_effect.incarnation, expired_effect.seq, 0)
            .unwrap();

        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        fwd.on_call(peer, effects_call(3, "stub", "stub_echo", false))
            .await;

        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_outcome_expired");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn lower_unseen_mutating_seq_is_fenced_above_the_floor() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-fence");
        let high_water = effect(5);

        store
            .ledger_admit_typed(
                "fp",
                &high_water,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("fp", &high_water, "response", b"ok", false, 0)
            .unwrap();

        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        fwd.on_call(peer, effects_call(4, "stub", "stub_echo", true))
            .await;

        let frame = recv_frame(&mut rx, "the fed_seq_fenced refusal of the lower sequence").await;
        assert_eq!(error_code(&frame), "fed_seq_fenced");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn row_quota_refuses_the_third_mutating_call_until_prune_frees_space() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-quota");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            2,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the admitted call's recorded terminal")
                .await
                .kind,
            "response"
        );
        fwd.on_call(peer, effects_call(2, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the admitted call's recorded terminal")
                .await
                .kind,
            "response"
        );

        fwd.on_call(peer, effects_call(3, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "the third call's fed_ledger_full refusal").await),
            "fed_ledger_full"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 2);

        store
            .ledger_note_confirmed_watermark("fp", &effect(2))
            .unwrap();
        store.ledger_prune("fp", INC, 2, 0).unwrap();

        fwd.on_call(peer, effects_call(4, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the admitted call's recorded terminal")
                .await
                .kind,
            "response"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 3);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn after_admitted_hook_reopens_as_an_orphan_with_zero_dispatch() {
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-admitted-hook");
        let (fwd, _rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        store
            .fault_hooks()
            .arm(FaultPoint::AfterAdmittedFsyncBeforeDispatch);

        let task = tokio::spawn(async move {
            let profile = test_peer();
            let peer = &profile.peers[0];
            fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
                .await;
        });
        let err = task.await.unwrap_err();
        assert!(err.is_panic());
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.queued_orphan_releases("fp"), 1);
        store.fault_hooks().clear();
        drop(dispatch);
        drop(store);

        let reopened = FedStore::open(&store_descriptor(&dir)).unwrap();
        assert_eq!(
            reopened.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        assert_eq!(
            reopened.ledger_orphans("fp", INC).unwrap(),
            std::collections::BTreeSet::from([1])
        );
        drop(reopened);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A cancel that lands after the admitted row committed, but before the
    /// call was handed to its dispatch task, releases the call unrun. The row
    /// is recorded as never dispatched, with its audit row, so reconciliation
    /// can prove the call did not run instead of reading an orphan.
    #[tokio::test]
    async fn cancel_after_the_admitted_commit_records_the_row_not_dispatched() {
        let profile = test_peer();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-cancel-after-commit");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        let fwd = Arc::new(fwd);
        let canceller = Arc::clone(&fwd);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::AfterAdmittedFsyncBeforeDispatch, move || {
                canceller.on_cancel(&effect(1))
            });

        fwd.on_call(
            &profile.peers[0],
            effects_call(1, "stub", "stub_echo", true),
        )
        .await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "the cancel refusal").await),
            "fed_cancelled"
        );
        // The proof is written on a blocking thread once the call is
        // released; wait for it rather than assume it already landed.
        let deadline = tokio::time::Instant::now() + TEST_EVENT_DEADLINE;
        while store.ledger_lookup("fp", &effect(1)).unwrap() != LedgerAnswer::NotDispatched {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the released row was never recorded as not dispatched"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.queued_orphan_releases("fp"), 0);
        assert_eq!(store.ledger_usage("fp").unwrap().reserved_bytes, 0);
        assert_eq!(fwd.execution_budget.available_permits(), 4);
        assert_eq!(
            audit_records(&dir, &effect(1))
                .into_iter()
                .filter(|(decision, _, _)| decision == "settled")
                .map(|(_, outcome, _)| outcome)
                .collect::<Vec<_>>(),
            vec![Some("not_dispatched".to_string())]
        );
        drop(fwd);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn after_outcome_hook_leaves_a_recorded_row_without_sending_a_terminal() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let recorded_body = br#"{ "spaced" : true }"#.to_vec();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: recorded_body.clone(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-outcome-hook");
        // The dispatch bound is a hang guard here, not part of the test: with a
        // short bound, a slow outcome fsync on a loaded host lets the bound's
        // ambiguous terminal reach the wire before the fault point is hit.
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(30),
        );
        // The hook panics just as an armed fault point would, but first says
        // it was reached. Waiting for that proves the call got as far as the
        // cut before the absence of a terminal is checked.
        let (cut_tx, cut_rx) = std::sync::mpsc::channel();
        store.fault_hooks().arm_callback(
            FaultPoint::AfterOutcomeFsyncBeforeTerminalSend,
            move || {
                let _ = cut_tx.send(());
                panic!("fed-module fault hook fired at AfterOutcomeFsyncBeforeTerminalSend");
            },
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        wait_for_test_signal(cut_rx, "the call never reached the outcome cut").await;
        if let Ok(frame) = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            panic!("the panic cut must happen before the terminal is queued; got {frame:?}");
        }
        store.fault_hooks().clear();
        drop(fwd);
        drop(dispatch);
        drop(rx);
        drop(store);

        let reopened = reopen_after_blocking_work(&dir, Duration::from_secs(30)).await;
        assert_eq!(
            reopened.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: recorded_body,
            }
        );
        drop(reopened);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn ledgered_deadline_keeps_dispatch_running_and_records_the_true_outcome_later() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"truth".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-truth");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(5),
        );
        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = 2_000;
        fwd.on_call(peer, inbound).await;

        let entered = tokio::time::timeout(TEST_EVENT_DEADLINE, dispatch.call_entered.acquire())
            .await
            .unwrap_or_else(|_| {
                panic!("ledger admission exceeded the deadline before dispatch was entered")
            })
            .expect("dispatch entry gate must remain open");
        entered.forget();
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);

        // ControlledDispatch remains inside call until released below, so this
        // terminal can only come from the running-dispatch deadline path.
        let frame = recv_frame(&mut rx, "the dispatch-deadline terminal").await;
        assert_eq!(error_code(&frame), "fed_deadline");
        assert_eq!(
            dispatch.cancels.load(Ordering::SeqCst),
            0,
            "a ledgered deadline must not cancel the running mutation"
        );
        dispatch.release_call();

        // Dispatch completion does not imply that the blocking ledger write has
        // finished. The gauge falls only after recording or abandoning the row.
        wait_for_gauge(&drain, 0).await;
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: b"truth".to_vec(),
            }
        );
        assert_eq!(
            audit_decisions(&dir, &effect(1)),
            vec!["allowed", "settled"]
        );
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "the late truth must not emit a second call_frame"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unreserved_settlement_failure_requeues_abandonment_idempotently() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response {
                body: b"too-late".to_vec(),
                binary: false,
            },
            Duration::from_millis(40),
        ));
        let (store, dir) = temp_store("unreserved-settlement");
        let (forwarder, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            1,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );
        let call = effects_call(1, "stub", "stub_echo", true);
        let effect = call.effect.clone();
        forwarder.on_call(peer, call).await;
        wait_for_live_reservation(&store, &effect).await;
        store.abandon_admitted("fp", &effect).unwrap();
        store
            .ledger_note_confirmed_watermark("fp", &effect)
            .unwrap();
        assert_eq!(store.ledger_usage("fp").unwrap().reserved_bytes, 0);

        assert_eq!(
            error_code(&recv_frame(&mut rx, "unreserved settlement ambiguity").await),
            FED_DISPATCH_AMBIGUOUS,
            "an unreserved orphan must notify without claiming a durable outcome"
        );
        wait_for_in_flight_drain(&forwarder).await;
        assert_eq!(store.queued_orphan_releases("fp"), 1);
        store
            .ledger_note_confirmed_watermark("fp", &effect)
            .unwrap();
        assert_eq!(store.queued_orphan_releases("fp"), 0);
        assert!(matches!(
            store.ledger_lookup("fp", &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    async fn assert_settlement_failure_terminal(panic: bool, proof: bool) {
        let profile = test_peer();
        let dispatch = Arc::new(FakeDispatch::quick(if proof {
            DispatchOutcome::NotDispatched("before queue".into(), None)
        } else {
            DispatchOutcome::Response {
                body: b"unpersisted".to_vec(),
                binary: false,
            }
        }));
        let (store, dir) = temp_store("settle-failure-terminal");
        let (mut forwarder, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            1,
            64,
            u64::MAX,
            Duration::from_secs(30),
        );
        forwarder.admission = Arc::new(FailingSettlementAdmission {
            inner: LedgerAdmission::new(Arc::clone(&store), 64, u64::MAX, EffectRegistry::new()),
            panic,
        });
        let call = effects_call(1, "stub", "stub_echo", true);
        let effect = call.effect.clone();
        forwarder.on_call(&profile.peers[0], call.clone()).await;
        let terminal = recv_frame(&mut rx, "ambiguous terminal after settlement failure").await;
        assert_eq!(error_code(&terminal), FED_DISPATCH_AMBIGUOUS);
        assert!(!String::from_utf8_lossy(&terminal.body).contains("private"));
        wait_for_in_flight_drain(&forwarder).await;
        assert!(
            rx.try_recv().is_err(),
            "one terminal per completed dispatch"
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        let connection = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        let state: String = connection.query_row(
            "SELECT state FROM dedup_ledger WHERE peer_fp = 'fp' AND incarnation = ?1 AND seq = ?2",
            rusqlite::params![effect.incarnation, i64::try_from(effect.seq).unwrap()], |row| row.get(0),
        ).unwrap();
        assert_eq!(
            state, "admitted",
            "failed settle keeps the original admitted row"
        );
        assert_eq!(store.queued_orphan_releases("fp"), 1);
        forwarder.on_call(&profile.peers[0], call).await;
        assert_eq!(
            error_code(&recv_frame(&mut rx, "duplicate refusal").await),
            "fed_seq_fenced"
        );
        assert_eq!(
            dispatch.calls.load(Ordering::SeqCst),
            1,
            "settlement failure must not permit redispatch"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn settle_failure_emits_ambiguous_terminal_and_keeps_admitted_row() {
        assert_settlement_failure_terminal(false, false).await;
    }

    #[tokio::test]
    async fn settle_task_panic_emits_ambiguous_terminal_and_keeps_admitted_row() {
        assert_settlement_failure_terminal(true, false).await;
    }

    #[tokio::test]
    async fn non_dispatch_storage_failure_and_completion_panic_never_emit_not_sent() {
        assert_settlement_failure_terminal(false, true).await;
        assert_settlement_failure_terminal(true, true).await;
    }

    #[tokio::test]
    async fn harness_refusal_before_admission_has_no_row_but_identity_change_records_a_proof() {
        for late in [false, true] {
            let allowed = Arc::new(std::sync::atomic::AtomicBool::new(late));
            let inner = crate::subc::ConsumerDispatchShared::disconnected();
            inner.set_scripted_outcome(DispatchOutcome::Response {
                body: b"must not run".to_vec(),
                binary: false,
            });
            let provider = Arc::clone(&allowed);
            let dispatch = Arc::new(crate::subc::PeerDispatch::with_identity_provider(
                Arc::clone(&inner),
                Arc::new(move || {
                    subc_protocol::BindIdentity::new(
                        if provider.load(Ordering::SeqCst) {
                            "fed-computer:abc"
                        } else {
                            "fed-phone:abc"
                        },
                        "identity-change-test",
                    )
                }),
            ));
            let (store, dir) = temp_store("harness-proof");
            let own = fed_core::identity::DeviceKeypair::generate()
                .unwrap()
                .public();
            let peer_key = fed_core::identity::DeviceKeypair::generate()
                .unwrap()
                .public();
            let profile = Profile::parse_with_computer_peers(&json!({
                "device_key_path": "/tmp/fed.key",
                "expose_profiles": {"test": {"expose": [{"module":"claustrum","operation":"secret.unlisted"}]}},
                "peers": [{"name":"p", "public_key_hex": peer_key.to_hex(), "expose_profile":"test",
                    "bind_identity":{"project_root":"/a","session":"s"}}]
            }).to_string(), own, |_| true).unwrap();
            let mut catalog = management_catalog(1, WireOpKind::Mutate);
            catalog.modules[0].module_id = "claustrum".into();
            catalog.modules[0].management.as_mut().unwrap().operations[0].name =
                "secret.unlisted".into();
            let admission = Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                EffectRegistry::new(),
            ));
            let (fwd, mut rx, _, _catalog) =
                catalog_forwarder(dispatch, admission, Arc::clone(&store), 4, true, catalog);
            if late {
                store.fault_hooks().arm_callback(
                    FaultPoint::AfterAdmittedFsyncBeforeDispatch,
                    move || {
                        allowed.store(false, Ordering::SeqCst);
                    },
                );
            }
            let mut inbound = management_call(1, "claustrum", "secret.unlisted");
            inbound.mutating = Some(true);
            inbound.authority_snapshot.static_expose = Arc::from([ExposeEntry::Operation {
                module: "claustrum".into(),
                operation: "secret.unlisted".into(),
            }]);
            fwd.on_call(&profile.peers[0], inbound).await;
            assert_eq!(
                error_code(&recv_frame(&mut rx, "harness refusal").await),
                if late {
                    "fed_target_unavailable"
                } else {
                    "fed_not_exposed"
                }
            );
            assert_eq!(inner.dispatched_calls(), 0);
            assert_eq!(
                store.ledger_lookup("fp", &effect(1)).unwrap(),
                if late {
                    LedgerAnswer::NotDispatched
                } else {
                    LedgerAnswer::NotFound {
                        ledger_complete: true,
                    }
                }
            );
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[tokio::test]
    async fn slow_pin_probe_returns_retryable_refusal_and_records_no_dispatch() {
        let (consumer, mut daemon, late_answer) =
            crate::subc::scripted_daemon::start_with_slow_pin_answer("slow-pin-mutation").await;
        assert!(consumer.supports_target_pins());
        let dispatch = Arc::new(crate::subc::PeerDispatch::new(
            consumer,
            subc_protocol::BindIdentity::new("fed", "slow-pin-mutation"),
        ));
        let (store, dir) = temp_store("slow-pin-mutation");
        let admission = Arc::new(LedgerAdmission::new(
            Arc::clone(&store),
            64,
            u64::MAX,
            EffectRegistry::new(),
        ));
        let (fwd, mut rx, _, _catalog) = catalog_forwarder(
            dispatch,
            admission,
            Arc::clone(&store),
            4,
            true,
            tool_catalog(1, WireExecutionMode::Mutating),
        );
        let profile = test_peer();
        fwd.on_call(
            &profile.peers[0],
            effects_call(1, "stub", "stub_echo", true),
        )
        .await;
        let refusal = tokio::select! {
            biased;
            frame = daemon.next_of(subc_protocol::FrameType::Request) => {
                panic!("the call must not send route.open or a module request: {frame:?}");
            }
            refusal = recv_frame(&mut rx, "slow pin refusal") => refusal,
        };
        assert_eq!(error_code(&refusal), "fed_target_unavailable");
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotDispatched,
        );
        tokio::time::timeout(TEST_EVENT_DEADLINE, late_answer)
            .await
            .expect("the forwarded call asked for the consumer's first description")
            .unwrap();
        std::fs::remove_dir_all(dir).ok();
    }

    // These labels drive the same already-classified fake outcome. This test
    // pins downstream persistence and replay fences, not SDK classification.
    #[tokio::test]
    async fn classified_non_dispatch_outcome_commits_before_refusal_and_fences_replays() {
        for cause in [
            "RouteOpenRefused",
            "RouteOpenAbandoned",
            "BeforeQueue",
            "WriterCapacity",
            "WriterRejected",
            "DaemonRefusedBeforeForward",
            "StaleRouteHandle",
            "CapabilityUnprovided",
            "CapabilityAmbiguous",
            "InvalidCapabilityIdentifier",
            "ConsumerNotConnected",
        ] {
            let profile = test_peer();
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::NotDispatched(
                cause.into(),
                None,
            )));
            let (store, dir) = temp_store(cause);
            let (fwd, mut rx) = ledger_forwarder(
                Arc::clone(&dispatch),
                Arc::clone(&store),
                4,
                64,
                u64::MAX,
                Duration::from_secs(30),
            );
            fwd.on_call(
                &profile.peers[0],
                effects_call(1, "stub", "stub_echo", true),
            )
            .await;
            assert_eq!(
                error_code(&recv_frame(&mut rx, cause).await),
                "fed_target_unavailable",
                "{cause}"
            );
            assert_eq!(
                store.ledger_lookup("fp", &effect(1)).unwrap(),
                LedgerAnswer::NotDispatched,
                "{cause}"
            );
            assert_eq!(store.ledger_quota_usage("fp").unwrap(), (1, 0));
            assert_eq!(
                audit_decisions(&dir, &effect(1)),
                vec!["allowed", "settled"]
            );
            for mutating in [true, false] {
                fwd.on_call(
                    &profile.peers[0],
                    effects_call(1, "stub", "stub_echo", mutating),
                )
                .await;
                assert_eq!(
                    error_code(&recv_frame(&mut rx, "fenced proof replay").await),
                    "fed_seq_fenced"
                );
            }
            assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[tokio::test]
    async fn late_non_dispatch_after_cancel_persists_without_a_second_terminal() {
        let profile = test_peer();
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::NotDispatched(
            "route open abandoned".into(),
            None,
        )));
        let (store, dir) = temp_store("late-proof");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(30),
        );
        fwd.on_call(
            &profile.peers[0],
            effects_call(1, "stub", "stub_echo", true),
        )
        .await;
        tokio::time::timeout(TEST_EVENT_DEADLINE, dispatch.call_entered.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        fwd.on_cancel(&effect(1));
        assert_eq!(
            error_code(&recv_frame(&mut rx, "cancel advisory").await),
            "fed_cancelled"
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        dispatch.release_call();
        wait_for_gauge(&drain, 0).await;
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotDispatched
        );
        assert_eq!(
            audit_decisions(&dir, &effect(1)),
            vec!["allowed", "settled"]
        );
        assert!(rx.try_recv().is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    /// A module terminal for a call the registry no longer tracks is not
    /// recorded in the ledger, so it must not reach the peer either: the peer
    /// would settle an outcome the ledger cannot replay or report.
    #[tokio::test]
    async fn unrecorded_module_terminal_is_withheld_as_ambiguous() {
        let profile = test_peer();
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"ran".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("unrecorded-terminal");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(30),
        );
        fwd.on_call(
            &profile.peers[0],
            effects_call(1, "stub", "stub_echo", true),
        )
        .await;
        dispatch.wait_call_entered().await;
        fwd.effect_registry.forget_ledgered(&effect(1));
        dispatch.release_call();
        let frame = recv_frame(&mut rx, "the withheld terminal").await;
        assert_eq!(error_code(&frame), "fed_dispatch_ambiguous");
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            },
            "the admitted row must stay outcome-unknown"
        );
        drop(fwd);
        std::fs::remove_dir_all(dir).ok();
    }

    /// The forwarder re-reads for another copy of an effect exactly before
    /// the refusals the calling machine settles as never run.
    #[test]
    fn never_ran_refusals_match_the_origin_classifier() {
        use cortexkit_fed_client::LedgeredTerminalDisposition;
        let effect = effect(1);
        for code in [
            "fed_not_exposed",
            "fed_unknown_module",
            "fed_bad_call",
            "fed_claim_unsupported",
            FED_PAYLOAD_NOT_ACCEPTED,
            FED_PAYLOAD_TOO_LARGE,
            "fed_busy",
            "fed_duplicate_effect",
            "fed_ledger_full",
            FED_NOT_READY,
            FED_TARGET_UNAVAILABLE,
            "fed_admission_fenced",
            "fed_internal",
            "fed_deadline",
            "fed_cancelled",
            "fed_session_closed",
            "fed_seq_fenced",
            "fed_outcome_expired",
            "fed_claim_mismatch",
            "fed_tombstoned",
            "fed_mutability_stale",
            "fed_not_authorized",
            FED_DISPATCH_AMBIGUOUS,
        ] {
            let body = serde_json::to_vec(&json!({"code": code, "message": "m"})).unwrap();
            let origin_never_ran = cortexkit_fed_client::nonsettling_terminal(
                fed_core::frame::CallFrameKind::Error,
                &body,
                false,
            )
            .is_none()
                && cortexkit_fed_client::ledgered_terminal_disposition(
                    &effect,
                    fed_core::frame::CallFrameKind::Error,
                    &body,
                ) == LedgeredTerminalDisposition::NotSent;
            assert_eq!(refusal_proves_never_ran(code), origin_never_ran, "{code}");
        }
    }

    #[tokio::test]
    async fn crash_after_non_dispatch_fsync_before_terminal_keeps_the_proof() {
        let profile = test_peer();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::NotDispatched(
            "before queue".into(),
            None,
        )));
        let (store, dir) = temp_store("proof-fsync-cut");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(30),
        );
        let (tx, signal) = std::sync::mpsc::channel();
        store.fault_hooks().arm_callback(
            FaultPoint::AfterOutcomeFsyncBeforeTerminalSend,
            move || {
                tx.send(()).unwrap();
                panic!("simulated crash after durable non-dispatch");
            },
        );
        fwd.on_call(
            &profile.peers[0],
            effects_call(1, "stub", "stub_echo", true),
        )
        .await;
        wait_for_test_signal(signal, "proof must reach the fsync cut").await;
        assert!(tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await
            .is_err());
        store.fault_hooks().clear();
        drop(fwd);
        drop(dispatch);
        drop(rx);
        drop(store);
        let reopened = reopen_after_blocking_work(&dir, Duration::from_secs(30)).await;
        assert_eq!(
            reopened.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotDispatched
        );
        assert!(reopened.ledger_orphans("fp", INC).unwrap().is_empty());
        drop(reopened);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn ambiguous_dispatch_keeps_admitted_row_and_fences_retry() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Ambiguous(
            "response channel closed after send".to_string(),
        )));
        let (store, dir) = temp_store("ledger-dispatch-ambiguous");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(&rx.recv().await.unwrap()),
            FED_DISPATCH_AMBIGUOUS
        );
        assert_eq!(fwd.in_flight(), 0);
        assert_eq!(store.queued_orphan_releases("fp"), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_seq_fenced");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn dispatch_task_panic_keeps_admitted_row_and_fences_retry() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::panics());
        let (store, dir) = temp_store("ledger-dispatch-panic");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(
                &recv_frame(
                    &mut rx,
                    "the fed_dispatch_ambiguous terminal of the panicked dispatch"
                )
                .await
            ),
            FED_DISPATCH_AMBIGUOUS
        );
        assert_eq!(fwd.in_flight(), 0);
        assert_eq!(store.queued_orphan_releases("fp"), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(
                &recv_frame(&mut rx, "the fed_seq_fenced refusal of the retried effect").await
            ),
            "fed_seq_fenced"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn late_ambiguous_dispatch_after_deadline_keeps_admitted_row() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Ambiguous(
            "response lost after execution".to_string(),
        )));
        let (store, dir) = temp_store("ledger-late-dispatch-ambiguous");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(5),
        );
        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = 2_000;
        fwd.on_call(peer, inbound).await;

        let entered = tokio::time::timeout(TEST_EVENT_DEADLINE, dispatch.call_entered.acquire())
            .await
            .unwrap_or_else(|_| {
                panic!("ledger admission exceeded the deadline before dispatch was entered")
            })
            .expect("dispatch entry gate must remain open");
        entered.forget();
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            error_code(&recv_frame(&mut rx, "the dispatch-deadline terminal").await),
            "fed_deadline"
        );
        assert_eq!(
            dispatch.cancels.load(Ordering::SeqCst),
            0,
            "a ledgered deadline must not cancel the running mutation"
        );

        dispatch.release_call();
        wait_for_gauge(&drain, 0).await;
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        assert_eq!(audit_decisions(&dir, &effect(1)), vec!["allowed"]);
        assert_eq!(store.queued_orphan_releases("fp"), 1);
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "a late ambiguous outcome must not emit a second terminal"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn dispatch_bound_expiry_leaves_an_orphan_and_releases_in_flight_state() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::never());
        let (store, dir) = temp_store("ledger-bound");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_millis(50),
        );
        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = 60_000;
        fwd.on_call(peer, inbound).await;

        // The bound sends one non-settling advisory, queued after the ledger
        // write that abandons the row, instead of leaving the peer waiting
        // for its own 60 s deadline. It records nothing as the outcome.
        let advisory = recv_frame(&mut rx, "the advisory at the dispatch bound").await;
        assert_eq!(error_code(&advisory), FED_DISPATCH_AMBIGUOUS);
        wait_for_in_flight_drain(&fwd).await;
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "bound expiry sends exactly one frame"
        );
        assert_eq!(dispatch.cancels.load(Ordering::SeqCst), 1);
        assert_eq!(store.queued_orphan_releases("fp"), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn oversized_module_response_is_replaced_before_ledger_settlement() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let module_body = vec![b'x'; 5_000];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: module_body.clone(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-oversized-response");
        let (fwd, mut rx) = ledger_forwarder_with_cap(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
            4_096,
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let transmitted = recv_frame(&mut rx, "the admitted call's recorded terminal").await;
        assert_eq!(error_code(&transmitted), "fed_body_too_large");
        assert_ne!(transmitted.body, module_body);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "error".to_string(),
                body: transmitted.body,
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn replay_omits_body_only_when_current_peer_cap_is_too_small() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-replay-body-cap");
        let recorded_body = vec![b'r'; 5_000];
        let recorded_effect = effect(1);
        store
            .ledger_admit_typed(
                "fp",
                &recorded_effect,
                recorded_body.len() as u64,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("fp", &recorded_effect, "response", &recorded_body, false, 0)
            .unwrap();

        let (small_cap_forwarder, mut small_cap_rx) = ledger_forwarder_with_cap(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
            4_096,
        );
        small_cap_forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let omitted = recv_frame(
            &mut small_cap_rx,
            "the replay of the recorded effect with its body omitted",
        )
        .await;
        assert_eq!(omitted.kind, "response");
        assert!(omitted.body_omitted);
        assert!(omitted.body.is_empty());
        assert_eq!(
            store.ledger_lookup("fp", &recorded_effect).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: recorded_body.clone(),
            }
        );
        drop(small_cap_forwarder);
        drop(small_cap_rx);

        let (large_cap_forwarder, mut large_cap_rx) = ledger_forwarder_with_cap(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
            8_192,
        );
        large_cap_forwarder
            .on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let replay = recv_frame(&mut large_cap_rx, "the replay of the recorded effect").await;
        assert_eq!(replay.kind, "response");
        assert!(!replay.body_omitted);
        assert_eq!(replay.body, recorded_body);
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.ledger_lookup("fp", &recorded_effect).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: replay.body,
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn mutating_effect_replays_byte_verbatim_when_resent_as_pure() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let response_body = br#"{  "kept" : [ 1 , 2 ] }"#.to_vec();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: response_body.clone(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-smuggle");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let first = recv_frame(&mut rx, "the admitted call's recorded terminal").await;
        assert_eq!(first.kind, "response");
        assert_eq!(first.body, response_body);

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", false))
            .await;
        let replay = recv_frame(&mut rx, "the replay of the recorded effect").await;
        assert_eq!(replay.kind, "response");
        assert_eq!(replay.body, response_body);
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pure_effects_v1_calls_never_touch_the_serving_ledger() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-pure");
        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
        assert_eq!(store.ledger_meta_get("fp", INC).unwrap(), None);

        fwd.on_call(peer, effects_call(9, "stub", "stub_echo", false))
            .await;
        assert_eq!(rx.recv().await.unwrap().kind, "response");
        fwd.on_call(peer, effects_call(2, "stub", "stub_echo", false))
            .await;
        assert_eq!(rx.recv().await.unwrap().kind, "response");

        assert_eq!(store.ledger_quota_usage("fp").unwrap(), (0, 0));
        assert_eq!(store.ledger_meta_get("fp", INC).unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn new_incarnation_low_seq_admits_while_the_old_incarnation_still_replays() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"new-incarnation".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("ledger-incarnation");
        let old_effect = effect(1);
        store
            .ledger_admit_typed(
                "fp",
                &old_effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("fp", &old_effect, "response", b"old-incarnation", false, 0)
            .unwrap();

        let (fwd, mut rx) = ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            4,
            64,
            u64::MAX,
            Duration::from_secs(1),
        );

        let mut new_incarnation = effects_call(1, "stub", "stub_echo", true);
        new_incarnation.effect.incarnation = "99999999-9999-4999-8999-999999999999".to_string();
        fwd.on_call(peer, new_incarnation).await;
        let admitted = recv_frame(&mut rx, "the admitted call's recorded terminal").await;
        assert_eq!(admitted.kind, "response");
        assert_eq!(admitted.body, b"new-incarnation");

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let replay = recv_frame(&mut rx, "the old incarnation's recorded replay").await;
        assert_eq!(replay.kind, "response");
        assert_eq!(replay.body, b"old-incarnation");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn canonicalization_preserves_unknown_fields() {
        // §8.3: unknown fields survive the round trip (the flatten-map rule),
        // and the canonical bytes are exactly one JSON document.
        let body = br#"{"name":"read","arguments":{"path":"x"},"progress_token":"t","future_field":[1,2]}"#;
        let canonical = canonicalize_call_body(body).unwrap();
        assert_eq!(canonical.name, "read");
        let doc: serde_json::Value = serde_json::from_slice(&canonical.bytes).unwrap();
        assert_eq!(doc["future_field"], serde_json::json!([1, 2]));
        assert_eq!(doc["progress_token"], "t");
    }

    #[test]
    fn a_peer_supplied_preset_is_refused_not_stripped() {
        let refused = canonicalize_call_body(
            br#"{"name":"read","arguments":{"path":"x"},"preset":"reader"}"#,
        )
        .err()
        .expect("a peer-supplied preset must be refused");
        assert!(
            refused.contains("preset"),
            "the refusal names the field: {refused}"
        );
        // Positive control: the same call without it still canonicalizes.
        let canonical =
            canonicalize_call_body(br#"{"name":"read","arguments":{"path":"x"}}"#).unwrap();
        assert_eq!(canonical.name, "read");
        // Only the top-level field is the provider's preset; an argument that
        // happens to be called `preset` belongs to the tool.
        assert!(canonicalize_call_body(br#"{"name":"read","arguments":{"preset":"x"}}"#).is_ok());
    }

    // ---- serving drain: admission latch and the ledgered in-flight gauge ----

    /// A ledger-backed forwarder sharing `drain` with the test, the way every
    /// production session forwarder shares the process's drain state.
    fn drained_ledger_forwarder<D: LocalDispatch>(
        dispatch: Arc<D>,
        store: Arc<FedStore>,
        ledger_dispatch_max: Duration,
    ) -> (
        Forwarder<D>,
        mpsc::Receiver<OutboundCallFrame>,
        Arc<ServingDrain>,
    ) {
        let drain = ServingDrain::new();
        let (fwd, rx) = ledger_forwarder(dispatch, store, 4, 64, u64::MAX, ledger_dispatch_max);
        (fwd.with_serving_drain(Arc::clone(&drain)), rx, drain)
    }

    /// Rows the serving ledger holds for `effect`, read straight from SQLite
    /// rather than through the lookup API, so an admitted row cannot hide
    /// behind a lookup answer.
    fn dedup_ledger_rows(dir: &std::path::Path, effect: &EffectRef) -> i64 {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM dedup_ledger WHERE incarnation = ?1 AND seq = ?2",
            rusqlite::params![effect.incarnation.as_str(), effect.seq as i64],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// Wait for the dispatch task to release its post-settlement gauge, rather
    /// than infer durable completion from how long the module call has finished.
    async fn wait_for_gauge(drain: &ServingDrain, expected: u64) {
        crate::runtime::async_progress_probe::wait_until(&drain.completion_changed, || {
            drain.ledgered_in_flight() == expected
        })
        .await;
    }

    #[tokio::test]
    async fn refusal_diagnostics_when_draining_refuses_new_mutating_and_pure_calls() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let peer_fp = peer.public_key.fingerprint();
        let name = fed_core::pairing::display_safe(&peer.name);
        let mark = crate::rdv_control::install_test_logger();
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"ran".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("drain-refuses-new-calls");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(5),
        );
        assert!(drain.begin_draining(), "the first notice sets the latch");
        assert!(!drain.begin_draining(), "the latch is set once");

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let mutating = rx.recv().await.unwrap();
        assert_eq!(error_code(&mutating), "fed_busy");
        assert_eq!(error_message(&mutating), DRAINING_MESSAGE);

        fwd.on_call(peer, effects_call(2, "stub", "stub_echo", false))
            .await;
        let pure = rx.recv().await.unwrap();
        assert_eq!(error_code(&pure), "fed_busy");
        assert_eq!(error_message(&pure), DRAINING_MESSAGE);

        assert_eq!(
            dispatch.calls.load(Ordering::SeqCst),
            0,
            "nothing dispatched"
        );
        for seq in [1, 2] {
            assert_eq!(
                dedup_ledger_rows(&dir, &effect(seq)),
                0,
                "a drain refusal must leave no ledger row for seq {seq}"
            );
            // The drain refusal writes the same `fed_busy` audit row as any
            // other refusal made before dispatch.
            assert_eq!(audit_decisions(&dir, &effect(seq)), vec!["fed_busy"]);
            assert_eq!(
                audit_details(&dir, &effect(seq)),
                vec![Some(r#"{"code":"fed_busy"}"#.into())]
            );
        }
        let lines: Vec<_> = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|line| line.target == "forwarder" && line.message.contains(&peer_fp))
            .map(|line| {
                assert_eq!(line.level, tracing::Level::INFO);
                line.message
            })
            .collect();
        assert_eq!(lines, vec![format!("refused a call from a peer peer_id={peer_fp} name={name} module_name=stub operation=stub_echo code=fed_busy"); 2]);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Intact
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            },
            "the refused mutating call must stay provably never executed"
        );
        assert_eq!(drain.ledgered_in_flight(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Serves the built-in presence calls, as the production peer dispatch does.
    struct HeldPresenceAnswer(ControlledDispatch);

    #[async_trait::async_trait]
    impl LocalDispatch for HeldPresenceAnswer {
        fn permits_call(&self, _: &str, _: CallSurfaceKind, _: &str) -> bool {
            true
        }

        async fn call(
            &self,
            effect: &EffectRef,
            module: &str,
            surface: CallSurfaceKind,
            body: Vec<u8>,
            framed: bool,
        ) -> DispatchOutcome {
            self.0.call(effect, module, surface, body, framed).await
        }

        async fn cancel(&self, effect: &EffectRef) {
            self.0.cancel(effect).await;
        }
    }

    #[tokio::test]
    async fn draining_admits_presence_answers_without_counting_them() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(HeldPresenceAnswer(ControlledDispatch::new(
            DispatchOutcome::Response {
                body: b"{}".to_vec(),
                binary: false,
            },
        )));
        let (store, dir) = temp_store("drain-presence-answer");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(30),
        );
        assert!(drain.begin_draining());
        for (seq, method, mutating) in [
            (1, crate::presence::ANSWER, false),
            (2, crate::presence::ANSWER, true),
            (3, crate::presence::REQUEST_STATUS, false),
        ] {
            let mut call = management_call(seq, "callosum", method);
            call.mutating = Some(mutating);
            call.deadline_ms = 30_000;
            call.authority_snapshot.device_class = Some(crate::roster::DeviceClass::Phone);
            fwd.on_call(peer, call).await;
            dispatch.0.wait_call_entered().await;
            assert_eq!(drain.ledgered_in_flight(), 0, "{method} holds the drain");
            dispatch.0.release_call();
            let reply = recv_frame(&mut rx, "the presence reply during a drain").await;
            assert_eq!(
                (reply.kind, reply.body.as_slice()),
                ("response", &b"{}"[..])
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The drain refusal sits at the execution-slot step, after the ledger's
    /// dedup check, so a re-send of an effect that already executed is still
    /// answered its recorded terminal. A `fed_busy` here would settle an
    /// executed mutation `not_sent` at the origin.
    #[tokio::test]
    async fn draining_still_replays_a_recorded_effect() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"truth".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("drain-replays-recorded");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(5),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            recv_frame(&mut rx, "the admitted call's recorded terminal")
                .await
                .body,
            b"truth"
        );
        drain.begin_draining();

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        let replay = recv_frame(&mut rx, "the replay of the recorded effect").await;
        assert_eq!(replay.kind, "response");
        assert_eq!(replay.body, b"truth");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_call_admitted_before_the_drain_notice_completes_and_records() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"held-truth".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("drain-admitted-call-records");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(30),
        );

        let mut held = effects_call(1, "stub", "stub_echo", true);
        held.deadline_ms = 30_000;
        fwd.on_call(peer, held).await;
        dispatch.wait_call_entered().await;
        assert_eq!(
            drain.ledgered_in_flight(),
            1,
            "the admitted call is counted"
        );

        drain.begin_draining();
        fwd.on_call(peer, effects_call(2, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(
                &recv_frame(
                    &mut rx,
                    "the fed_busy refusal of the call sent after the drain notice"
                )
                .await
            ),
            "fed_busy"
        );
        assert_eq!(
            drain.ledgered_in_flight(),
            1,
            "the notice must not cut the admitted call"
        );

        dispatch.release_call();
        let terminal = recv_frame(&mut rx, "the admitted call's recorded terminal").await;
        assert_eq!(terminal.effect, effect(1));
        assert_eq!(terminal.kind, "response");
        assert_eq!(terminal.body, b"held-truth");
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: b"held-truth".to_vec(),
            }
        );
        wait_for_gauge(&drain, 0).await;
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn ledgered_in_flight_gauge_rises_on_admit_and_falls_on_record() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::ModuleError(
            br#"{"code":"not_found","message":"no such thing"}"#.to_vec(),
        )));
        let (store, dir) = temp_store("drain-gauge-record");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(30),
        );
        assert_eq!(drain.ledgered_in_flight(), 0);

        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = 30_000;
        fwd.on_call(peer, inbound).await;
        dispatch.wait_call_entered().await;
        assert_eq!(drain.ledgered_in_flight(), 1);

        // A module error is a recorded outcome like a response.
        dispatch.release_call();
        assert_eq!(
            recv_frame(&mut rx, "the admitted call's recorded terminal")
                .await
                .kind,
            "error"
        );
        wait_for_gauge(&drain, 0).await;
        assert!(matches!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));

        // A pure call is never ledgered, so it never moves the gauge.
        fwd.on_call(peer, effects_call(2, "stub", "stub_echo", false))
            .await;
        dispatch.wait_call_entered().await;
        assert_eq!(drain.ledgered_in_flight(), 0);
        dispatch.release_call();
        recv_frame(&mut rx, "the pure call's terminal").await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn ledgered_in_flight_gauge_falls_when_a_panicking_dispatch_is_abandoned() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::panics());
        let (store, dir) = temp_store("drain-gauge-panic");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(5),
        );

        fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
            .await;
        assert_eq!(
            error_code(
                &recv_frame(
                    &mut rx,
                    "the fed_dispatch_ambiguous terminal of the panicked dispatch"
                )
                .await
            ),
            FED_DISPATCH_AMBIGUOUS
        );
        wait_for_gauge(&drain, 0).await;
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn ledgered_in_flight_gauge_falls_when_the_dispatch_bound_abandons_the_row() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::never());
        let (store, dir) = temp_store("drain-gauge-bound");
        let (fwd, _rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_millis(50),
        );
        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = 60_000;
        fwd.on_call(peer, inbound).await;

        wait_for_gauge(&drain, 0).await;
        assert_eq!(dispatch.cancels.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A cancel ends only the wire arm of a ledgered call: the dispatch keeps
    /// running and its late outcome is still recorded. The gauge must hold
    /// until then, and fall once it is.
    #[tokio::test]
    async fn ledgered_in_flight_gauge_holds_through_a_cancel_and_falls_on_the_late_record() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"late-truth".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("drain-gauge-cancel");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(30),
        );
        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = 30_000;
        fwd.on_call(peer, inbound).await;
        dispatch.wait_call_entered().await;
        assert_eq!(drain.ledgered_in_flight(), 1);

        fwd.on_cancel(&effect(1));
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_cancelled");
        assert_eq!(
            drain.ledgered_in_flight(),
            1,
            "the cancelled dispatch is still running and unrecorded"
        );

        dispatch.release_call();
        wait_for_gauge(&drain, 0).await;
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: b"late-truth".to_vec(),
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn late_completion_audit_does_not_block_async_heartbeat() {
        let profile = test_peer();
        let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
            body: b"late-truth".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store("late-completion-progress");
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(120),
        );
        let mut inbound = effects_call(1, "stub", "stub_echo", true);
        inbound.deadline_ms = 120_000;
        fwd.on_call(&profile.peers[0], inbound).await;
        dispatch.wait_call_entered().await;
        fwd.on_cancel(&effect(1));
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_cancelled");
        let (park, progress) = crate::runtime::async_progress_probe::probe();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeLedgerCommit, park);
        dispatch.release_call();
        let progressed = progress.await.unwrap();
        wait_for_gauge(&drain, 0).await;
        assert!(
            progressed,
            "late completion blocked the async heartbeat until the store was released"
        );
        assert!(
            !matches!(
                store.ledger_lookup("fp", &effect(1)).unwrap(),
                LedgerAnswer::Recorded { .. }
            ),
            "failed late commit must not claim a recorded outcome"
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(test)]
mod claim_vectors {
    use super::*;
    use fed_core::{
        frame::encode_frame,
        session::{call_frame_header, call_header, call_header_with_claim},
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};

    #[test]
    fn claims_vectors_match_production_builders() {
        let incarnation = "00112233-4455-6677-8899-aabbccddeeff";
        let claims = [
            (
                "agent",
                json!({"kind":"agent","agent_id":"a".repeat(256),"agent_name":"Sage"}),
            ),
            (
                "worker",
                json!({"kind":"worker","owner_module_id":"prefrontal-core","worker_ref":"a".repeat(64),"on_behalf_of":"sage","agent_name":"Sage"}),
            ),
            ("run", json!({"kind":"run","agent_id":"sage"})),
            (
                "flow",
                json!({"kind":"flow","flow_id":"digest","flow_version":9_007_199_254_740_991_u64,"flow_install_id":"install","flow_code_hash":"a".repeat(64),"flow_name":"Morning digest"}),
            ),
        ];
        let mut rows = Vec::new();
        for (name, claim) in claims {
            let claim = crate::claims::Claim::parse(&claim).unwrap().wire();
            let header = call_header_with_claim(
                &call_header(
                    incarnation,
                    1,
                    "fixture-module",
                    Some(&CallSurface::Tool),
                    Some(true),
                    None,
                    30_000,
                ),
                Some(&claim),
            );
            let body = br#"{"name":"mutate","arguments":{}}"#;
            rows.push(json!({"name":name,"header":serde_json::from_slice::<Value>(&header).unwrap(),"body":serde_json::from_slice::<Value>(body).unwrap(),"frame_hex":hex::encode(encode_frame(&header,body).unwrap())}));
        }
        for code in ["fed_claim_unsupported", "fed_claim_mismatch"] {
            let frame = OutboundCallFrame::error(
                &EffectRef {
                    incarnation: incarnation.into(),
                    seq: 1,
                },
                code,
                "claim refused",
            );
            let header = call_frame_header(
                incarnation,
                1,
                frame.kind,
                frame.binary,
                true,
                frame.body_omitted,
            );
            rows.push(json!({"name":code,"header":serde_json::from_slice::<Value>(&header).unwrap(),"body":serde_json::from_slice::<Value>(&frame.body).unwrap(),"frame_hex":hex::encode(encode_frame(&header,&frame.body).unwrap())}));
        }
        assert_eq!(rows.len(), 6);
        let text = rows
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>();
        let sums = format!(
            "{}  claims.jsonl\n",
            hex::encode(Sha256::digest(text.as_bytes()))
        );
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/fed-agent-claims-v1");
        if std::env::var_os("CALLOSUM_GENERATE_CLAIM_VECTORS").is_some() {
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("claims.jsonl"), &text).unwrap();
            std::fs::write(directory.join("SHA256SUMS"), &sums).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(directory.join("claims.jsonl")).unwrap(),
            text
        );
        assert_eq!(
            std::fs::read_to_string(directory.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}
