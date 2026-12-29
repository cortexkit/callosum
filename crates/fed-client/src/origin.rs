//! Catalog-driven calls over an already authenticated session.

use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    fmt,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use fed_core::{
    catalog::{
        translate_snapshot, validate_class_a, CatalogError, CatalogNegotiation, RemoteModule,
        WireExecutionMode, WireOpKind,
    },
    frame::{CallFrameKind, CallSurface, EffectRef, FedFrame, FedHeader},
    session::{
        call_cancel_header, call_header, AnswerDeadline, NegotiatedSession, OutboundFrame,
        SessionHandle, SessionSendError, SessionSendPermit, FEATURE_PRESENCE_MARKS_V1,
        FEATURE_PRESENCE_RESULT_V1, FEATURE_PRESENCE_REVIEW_V1, FEATURE_PRESENCE_WORDS_V1,
    },
    strict_json,
};
use tokio::{
    runtime::Handle,
    sync::{oneshot, Notify},
    time::{timeout, timeout_at, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::{
    coordinator::{CatalogLease, OriginMutation, QUEUE_TIMEOUT, SHUTDOWN_BYE},
    recovery::Asked,
    work::Work,
    ClientCoordinator, ClientStore, CoordinatorError, MutationVerdict, OperationKind,
    OriginSession, PendingStatusQueries, RecoverySettlement, RecoveryWaiters, Terminal,
    ToolExecutionMode, Watch, WatchError,
};

/// How long the answer to a change may still come after the caller's deadline.
/// The peer has the same time limit but counts it from the arrival of the call,
/// so its own `fed_deadline` comes a little after ours.
const LATE_ANSWER_WAIT: Duration = Duration::from_secs(2);

/// An owned view of the peer catalog applied to one session.
/// Entries describe what the peer advertised, not a guarantee that a call will succeed.
#[derive(Debug, Clone, PartialEq)]
pub struct AppliedCatalog {
    /// The applied catalog generation. Use it to wait for a newer snapshot on this session.
    pub generation: u64,
    /// The modules with usable catalog entries, ordered by module ID.
    pub modules: Vec<AppliedModule>,
}

/// A remote module's advertised capabilities and callable surfaces.
#[derive(Debug, Clone, PartialEq)]
pub struct AppliedModule {
    /// The module ID to pass when making a call.
    pub module_id: String,
    /// Capability words advertised by the module. Treat a missing word as not
    /// provided, including when an older peer sends no words. These words do
    /// not grant access to any tool or operation.
    pub provides: Vec<String>,
    /// The usable tool entries, ordered by name.
    pub tools: Vec<AppliedTool>,
    /// The usable management operations, ordered by name.
    pub operations: Vec<AppliedOperation>,
}

/// A tool advertised by a remote module.
#[derive(Debug, Clone, PartialEq)]
pub struct AppliedTool {
    /// The tool name to use in a tool request.
    pub name: String,
    /// The peer's declared execution mode. Both `Mutating` and `Unfenceable`
    /// tools use the mutating call API.
    pub execution_mode: ToolExecutionMode,
    /// The advertised maximum raw payload size in bytes. Always `None` for
    /// tools, since framed payloads are defined only for management calls.
    pub payload_max_bytes: Option<u64>,
}

/// A management operation advertised by a remote module.
#[derive(Debug, Clone, PartialEq)]
pub struct AppliedOperation {
    /// The operation name to use as the management method or watch target.
    pub name: String,
    /// Whether the operation is a query or a mutation.
    pub kind: OperationKind,
    /// Whether the operation takes a call or opens a watch.
    pub delivery: OperationDelivery,
    /// The advertised maximum raw payload size in bytes, or `None` when not
    /// declared. A framed call also requires session support for framing.
    pub payload_max_bytes: Option<u64>,
}

/// How a remote management operation delivers its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationDelivery {
    /// Invoke this operation as a call that returns a terminal result.
    Unary,
    /// Subscribe to this operation using [`OriginSession::open_watch`].
    Watch,
}

/// The origin's dispatch classification, not an authorization decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallMutability {
    /// The applied snapshot lists a mutating or unfenceable operation.
    Mutating,
    /// The applied snapshot lists a pure operation.
    Pure,
    /// The applied snapshot does not list this name on this surface.
    Unlisted,
}

/// Classify a name against the selected module's applied catalog entries.
/// Pass empty maps for an unlisted module. Only a `Pure` name may be sent as a
/// pure call. An unlisted name may be a change the snapshot has not caught up
/// with, and the peer cannot tell: its own catalog can be just as old. So an
/// unlisted name is sent as a change request, with a send-log row first and a
/// serving ledger row, which makes a lost reply recoverable and a retry safe.
pub fn classify_call(
    surface: &CallSurface,
    name: Option<&str>,
    tool_modes: &HashMap<String, WireExecutionMode>,
    operation_kinds: &HashMap<String, WireOpKind>,
) -> CallMutability {
    use CallMutability::{Mutating, Pure, Unlisted};
    let Some(name) = name else { return Unlisted };
    match surface {
        CallSurface::Tool => match tool_modes.get(name) {
            Some(WireExecutionMode::Mutating | WireExecutionMode::Unfenceable) => Mutating,
            Some(_) => Pure,
            None => Unlisted,
        },
        CallSurface::Management => match operation_kinds.get(name) {
            Some(WireOpKind::Mutate) => Mutating,
            Some(WireOpKind::Query) => Pure,
            None => Unlisted,
        },
        CallSurface::Unknown(_) => Unlisted,
    }
}

/// Bytes to send for a call; framed requests always use the management surface.
pub enum OriginRequest {
    /// An unframed tool or management request. Its bytes are sent unchanged.
    Unary {
        /// The surface whose name field and catalog entries classify the call.
        surface: CallSurface,
        /// The JSON request body.
        body: Vec<u8>,
    },
    /// A management request with a JSON head and an opaque byte payload.
    Framed {
        /// The JSON management request, including `method` and `params`.
        head: Vec<u8>,
        /// The raw payload, possibly empty.
        payload: Vec<u8>,
    },
}

/// When a change goes out, compared with the other changes of this device to
/// the same computer.
///
/// Up to 4 changes to a computer are out at once, fewer if the computer allows
/// fewer. A change is out until its outcome is known and saved, also if its
/// connection is lost meanwhile and it runs on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeOrder {
    /// After the outcome of every earlier change with the same name is saved.
    /// Changes with different names don't wait for each other.
    ///
    /// An earlier change can run on after its call has returned
    /// [`OriginCallError::OutcomeUnknown`]. This one then still waits for it, on
    /// this connection or a later one, until its own deadline. Only a restart of
    /// the app ends that: the names aren't saved, so a change that still runs
    /// from before isn't waited for.
    ///
    /// The name is this app's own and is never sent. The name of the module is
    /// a good choice if the app needs no order across modules. With one name
    /// for every change, for example `InTurn(String::new())`, they go out one at
    /// a time.
    InTurn(String),
    /// In no order. The changes in turn leave one place free for these, if the
    /// computer allows more than one change at once. Use it for "Stop" and the
    /// like, which must not wait behind a slow change.
    Now,
}

/// A local refusal or interruption, distinct from a terminal returned by the peer.
/// [`Self::verdict`] says whether a change may have run.
#[derive(Debug)]
pub enum OriginCallError {
    /// There is no applied catalog on this session yet.
    CatalogNotReady,
    /// The snapshot could not be translated.
    InvalidCatalog(CatalogError),
    /// This client's in-process call state could not be accessed safely,
    /// for example after a thread panicked while holding it.
    StateUnavailable,
    /// Use the mutation entry point for the catalog entry.
    MutationRequired,
    /// The snapshot does not classify this name as mutating.
    NotMutating,
    /// The session did not negotiate the requested surface.
    SurfaceUnsupported,
    /// The session did not negotiate framed management calls.
    FramingUnsupported,
    /// The head is not a valid, size-bounded management request object.
    InvalidHead,
    /// The operation does not advertise a valid raw-payload limit.
    PayloadUnsupported,
    /// The raw payload exceeds the catalog declaration.
    PayloadTooLarge,
    /// The encoded request exceeds the session body limit.
    BodyTooLarge,
    /// The deadline is outside the configured wire range.
    InvalidDeadline,
    /// The call deadline elapsed before it was enqueued.
    Deadline,
    /// The session closed before a call could be enqueued.
    SessionClosed,
    /// A call was enqueued, but its outcome could not be established in time.
    /// A change may still have run, or run later. Unless the cause is
    /// [`UnknownCause::NobodyKnows`], the library goes on asking the computer,
    /// also after a reconnect or a restart of the app, for as long as the
    /// computer works on the change. It records in the store what it learns,
    /// which can also be that nobody knows. It never sends the change again. An
    /// outcome that comes after this error isn't reported. With
    /// [`UnknownCause::AnswerLeftOut`] the change ran, and only its answer is
    /// missing.
    OutcomeUnknown {
        /// The original effect ID; allocating a fresh ID may repeat an effect.
        effect: EffectRef,
        /// Why nobody knows the outcome, for the app to act on.
        cause: UnknownCause,
        /// Whether the enqueued call was a change or had effects.
        may_have_effects: bool,
        /// The same in words, for a log.
        reason: String,
    },
    /// A terminal replay omitted its body.
    BodyOmitted,
    /// Recovery durably established that the operation did not dispatch.
    NotSent,
    /// Recovery could not establish whether the operation dispatched.
    Ambiguous,
    /// Origin coordination, persistence, or queueing failed.
    Coordinator(CoordinatorError),
}

/// Why the outcome of a call isn't known; see
/// [`OriginCallError::OutcomeUnknown`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnknownCause {
    /// The computer didn't answer before the deadline, although it was
    /// connected. A change may still be running there. If the connection was
    /// lost in between, the computer has said since that it still is.
    DeadlinePassed,
    /// The connection ended before the answer came. For a change, the next
    /// connection didn't bring the outcome before the deadline either. The
    /// change may still be running.
    ConnectionEnded,
    /// The computer has no outcome of the change and isn't working on it either,
    /// for example because it was started again in between. The change may have
    /// run in full, in part or not at all. Nobody will find out any more, so
    /// only a look at the change's effect helps. Computers with an older version
    /// also give this answer for a change that is still running.
    NobodyKnows,
    /// The app has stopped the coordinator.
    Stopped,
    /// This device failed, for example its store. The computer may well have
    /// answered.
    DeviceFailed,
    /// The answer is longer than this device allows
    /// ([`LeafDialConfig::max_body_bytes`](crate::LeafDialConfig::max_body_bytes)),
    /// and the computer left it out. A change with this cause ran, so don't send
    /// it again; the reason in words says whether it ended with an error. The
    /// library asks once for each new connection and records the answer when the
    /// limit is high enough again.
    ///
    /// The cause is the same if the answer was saved here, but this device's
    /// store doesn't keep its body.
    AnswerLeftOut,
}

impl UnknownCause {
    /// The cause in an error that ended the wait for the outcome.
    fn of(error: &OriginCallError) -> Self {
        match error {
            OriginCallError::Deadline => Self::DeadlinePassed,
            OriginCallError::SessionClosed => Self::ConnectionEnded,
            OriginCallError::Ambiguous => Self::NobodyKnows,
            OriginCallError::BodyOmitted => Self::AnswerLeftOut,
            OriginCallError::Coordinator(CoordinatorError::Stopped) => Self::Stopped,
            _ => Self::DeviceFailed,
        }
    }
}

impl OriginCallError {
    /// Explains a call that ended without a peer terminal. The dispatch proof
    /// is the same one used when deciding whether a change is safe to retry.
    /// `BodyOmitted` alone doesn't say whether the call was a change.
    pub fn cause(&self, target: &crate::CauseTarget<'_>) -> Option<fed_core::causes::Cause> {
        use fed_core::causes::{self, Started};
        let target = || target.value();
        if self.verdict() == MutationVerdict::DidNotRun {
            return Some(causes::not_sent(target()).with_started(Started::NO));
        }
        let cause = match self {
            Self::OutcomeUnknown { cause, .. } => match cause {
                UnknownCause::DeadlinePassed => causes::no_answer_in_time(target()),
                UnknownCause::ConnectionEnded => causes::connection_lost(target()),
                UnknownCause::NobodyKnows => causes::outcome_forgotten(target()),
                UnknownCause::AnswerLeftOut => causes::too_large(None),
                UnknownCause::Stopped => return None,
                UnknownCause::DeviceFailed => causes::internal_fault(),
            },
            Self::BodyOmitted => causes::too_large(None),
            Self::Ambiguous => causes::connection_lost(target()),
            _ => causes::internal_fault(),
        };
        Some(match self {
            Self::OutcomeUnknown {
                cause: UnknownCause::AnswerLeftOut,
                may_have_effects: true,
                ..
            } => cause.with_started(Started::YES),
            Self::OutcomeUnknown {
                may_have_effects: true,
                ..
            } => cause.with_started(Started::UNKNOWN),
            _ => cause,
        })
    }

    /// Whether the change ran, when a mutating call ends with this error
    /// instead of a terminal.
    ///
    /// [`MutationVerdict::DidNotRun`] is given only when it is certain that the
    /// change never ran; it may then be sent again.
    /// In every other case the answer is [`MutationVerdict::Unknown`], also
    /// where a run is only unlikely. The answer is never
    /// [`MutationVerdict::Ran`]: a change whose answer was left out
    /// ([`UnknownCause::AnswerLeftOut`]) did run, but the app can't tell from
    /// this whether it succeeded.
    ///
    /// Use it with the errors of [`ClientCoordinator::call_mutating`] and
    /// [`ClientCoordinator::call_mutating_with_verdict`].
    pub fn verdict(&self) -> MutationVerdict {
        match self {
            // Checks on the arguments and on the session, all made before the
            // request is queued.
            Self::CatalogNotReady
            | Self::InvalidCatalog(_)
            | Self::MutationRequired
            | Self::NotMutating
            | Self::SurfaceUnsupported
            | Self::FramingUnsupported
            | Self::InvalidHead
            | Self::PayloadUnsupported
            | Self::PayloadTooLarge
            | Self::BodyTooLarge
            | Self::InvalidDeadline
            // Once the request is queued, a deadline or a closed session is
            // reported as `OutcomeUnknown`, never as one of these two.
            | Self::Deadline
            | Self::SessionClosed
            // The computer's own record says that the change never ran.
            | Self::NotSent => MutationVerdict::DidNotRun,
            Self::Coordinator(error) => match error {
                // Refusals before the request is queued. As above, the same
                // events after that are reported as `OutcomeUnknown`.
                CoordinatorError::Stopped
                | CoordinatorError::EffectsUnsupported
                | CoordinatorError::RecoveryRequired
                | CoordinatorError::SessionReplaced
                | CoordinatorError::LeafConnectionBusy
                | CoordinatorError::WriteTimedOut
                | CoordinatorError::Send(_) => MutationVerdict::DidNotRun,
                CoordinatorError::Terminal(_)
                | CoordinatorError::TaskFailed(_)
                | CoordinatorError::Store(_)
                | CoordinatorError::FeatureDowngrade
                | CoordinatorError::Recovery(_)
                | CoordinatorError::SettlementConflict
                | CoordinatorError::InvalidMutationState
                | CoordinatorError::NonSettling { .. }
                | CoordinatorError::LaneUnavailable => MutationVerdict::Unknown,
            },
            // The state that says whether the request was queued can't be read.
            Self::StateUnavailable
            | Self::OutcomeUnknown { .. }
            | Self::BodyOmitted
            | Self::Ambiguous => MutationVerdict::Unknown,
        }
    }
}

impl fmt::Display for OriginCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::CatalogNotReady => "no catalog snapshot applied to the session",
            Self::InvalidCatalog(error) => return write!(f, "invalid catalog: {error}"),
            Self::StateUnavailable => "origin state is unavailable",
            Self::MutationRequired => "operation requires the mutating call entry point",
            Self::NotMutating => "operation is not designated as mutating",
            Self::SurfaceUnsupported => "call surface is not supported by the session",
            Self::FramingUnsupported => "framed management calls were not negotiated",
            Self::InvalidHead => "invalid framed management head",
            Self::PayloadUnsupported => "operation does not declare a framed payload limit",
            Self::PayloadTooLarge => "raw payload exceeds the operation's limit",
            Self::BodyTooLarge => "request exceeds the session body limit",
            Self::InvalidDeadline => "deadline is outside the allowed range",
            Self::Deadline => "call deadline elapsed",
            Self::SessionClosed => "call session closed",
            Self::OutcomeUnknown { effect, reason, .. } => {
                return write!(
                    f,
                    "call outcome unknown: {reason} [effect:{}:{}]",
                    effect.incarnation, effect.seq
                )
            }
            Self::BodyOmitted => "peer omitted the terminal body",
            Self::NotSent => "recovery established that the call did not dispatch",
            Self::Ambiguous => "recovery could not establish whether the call dispatched",
            Self::Coordinator(error) => return error.fmt(f),
        };
        f.write_str(message)
    }
}

impl Error for OriginCallError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidCatalog(error) => Some(error),
            Self::Coordinator(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoordinatorError> for OriginCallError {
    fn from(error: CoordinatorError) -> Self {
        Self::Coordinator(error)
    }
}

#[derive(Default)]
struct ModuleCalls {
    provides: Vec<String>,
    tool_modes: HashMap<String, WireExecutionMode>,
    operation_kinds: HashMap<String, WireOpKind>,
    operation_delivery: BTreeMap<String, String>,
    payload_limits: HashMap<String, u64>,
}

impl From<RemoteModule> for ModuleCalls {
    fn from(module: RemoteModule) -> Self {
        let mut operations = Self {
            provides: module.provides,
            operation_delivery: module.operation_delivery,
            ..Self::default()
        };
        for tool in module.tools {
            operations.tool_modes.insert(tool.name, tool.execution_mode);
        }
        for op in module
            .management
            .into_iter()
            .flat_map(|surface| surface.operations)
        {
            if let Some(max) = op.payload_max_bytes {
                operations.payload_limits.insert(op.name.clone(), max);
            }
            operations.operation_kinds.insert(op.name, op.kind);
        }
        operations
    }
}

pub(crate) struct Snapshot {
    pub(crate) generation: u64,
    modules: HashMap<String, ModuleCalls>,
}

#[cfg(test)]
thread_local! {
    pub(crate) static CATALOG_PROJECTION_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Snapshot {
    pub(crate) fn translate(
        generation: u64,
        body: &[u8],
        negotiated: &NegotiatedSession,
    ) -> Result<Self, CatalogError> {
        let modules = translate_snapshot(
            body,
            CatalogNegotiation {
                subscriptions: negotiated.peer_supports_subscriptions(),
            },
        )?;
        validate_class_a(&modules).map_err(CatalogError::ClassA)?;
        Ok(Self {
            generation,
            modules: modules
                .into_iter()
                .map(|module| (module.module_id.clone(), module.into()))
                .collect(),
        })
    }

    fn applied(&self) -> AppliedCatalog {
        #[cfg(test)]
        CATALOG_PROJECTION_BUILDS.with(|builds| builds.set(builds.get() + 1));
        let mut modules = Vec::with_capacity(self.modules.len());
        for (module_id, module) in &self.modules {
            let mut tools: Vec<_> = module
                .tool_modes
                .iter()
                .map(|(name, &execution_mode)| AppliedTool {
                    name: name.clone(),
                    execution_mode,
                    payload_max_bytes: None,
                })
                .collect();
            tools.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            let mut operations: Vec<_> = module
                .operation_kinds
                .iter()
                .map(|(name, &kind)| AppliedOperation {
                    name: name.clone(),
                    kind,
                    delivery: if module.operation_delivery.contains_key(name) {
                        OperationDelivery::Watch
                    } else {
                        OperationDelivery::Unary
                    },
                    payload_max_bytes: module.payload_limits.get(name).copied(),
                })
                .collect();
            operations.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            modules.push(AppliedModule {
                module_id: module_id.clone(),
                provides: module.provides.clone(),
                tools,
                operations,
            });
        }
        modules.sort_unstable_by(|a, b| a.module_id.cmp(&b.module_id));
        AppliedCatalog {
            generation: self.generation,
            modules,
        }
    }
}

type ReplyMap<T> = Mutex<HashMap<EffectRef, oneshot::Sender<T>>>;
pub(crate) type RecoveryReplies = ReplyMap<RecoverySettlement>;

struct LiveReply {
    terminal: Terminal,
    body_omitted: bool,
}

#[derive(Default)]
struct SessionState {
    closed: bool,
    rotating: bool,
    snapshot: Option<PublishedSnapshot>,
    catalog_lease: Option<CatalogLease>,
}

struct PublishedSnapshot {
    modules: HashMap<String, ModuleCalls>,
    ordered: Arc<AppliedCatalog>,
}

pub(crate) struct OriginWire {
    negotiated: NegotiatedSession,
    handle: SessionHandle,
    state: Mutex<SessionState>,
    catalog_changed: Notify,
    live: Arc<ReplyMap<LiveReply>>,
    live_changed: Arc<Notify>,
    recovered: Arc<RecoveryReplies>,
    /// Where this session's reader routes `effect_status` results, so an
    /// uncertain mutation can be settled on the live session.
    pub(crate) pending: PendingStatusQueries,
}

impl OriginWire {
    pub(crate) fn new(
        negotiated: NegotiatedSession,
        handle: SessionHandle,
        catalog_lease: CatalogLease,
        recovered: Arc<RecoveryReplies>,
        pending: PendingStatusQueries,
    ) -> Self {
        Self {
            negotiated,
            handle,
            state: Mutex::new(SessionState {
                catalog_lease: Some(catalog_lease),
                ..SessionState::default()
            }),
            catalog_changed: Notify::new(),
            live: Arc::default(),
            live_changed: Arc::default(),
            recovered,
            pending,
        }
    }

    /// End this session before it writes anything more.
    pub(crate) fn fence(&self) {
        self.handle.fence();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Hand the outcome of a change of an earlier session to its caller, if one
    /// still waits. The outcome is saved.
    pub(crate) fn deliver_recovered(&self, effect: &EffectRef, settlement: RecoverySettlement) {
        let waiter = self
            .recovered
            .lock()
            .ok()
            .and_then(|mut registry| registry.remove(effect));
        if let Some(waiter) = waiter {
            let _ = waiter.send(settlement);
        }
    }
}

impl OriginSession {
    /// Whether the peer's authenticated hello advertised support for review watches.
    /// Check the replacement session again after reconnecting before sending
    /// `reviews: true` on `callosum.presence_watch`.
    pub fn peer_announces_presence_review(&self) -> bool {
        self.peer_announces(FEATURE_PRESENCE_REVIEW_V1)
    }

    /// Whether the peer's authenticated hello advertised support for the
    /// `marks` member. Check the replacement session again after reconnecting
    /// before sending `marks: true` on `callosum.presence_watch`.
    pub fn peer_announces_presence_marks(&self) -> bool {
        self.peer_announces(FEATURE_PRESENCE_MARKS_V1)
    }

    /// Whether the peer's authenticated hello advertised support for the
    /// `words` member. Check the replacement session again after reconnecting
    /// before sending `words: true` on `callosum.presence_watch`.
    pub fn peer_announces_presence_words(&self) -> bool {
        self.peer_announces(FEATURE_PRESENCE_WORDS_V1)
    }

    /// Whether the peer's authenticated hello advertised support for the
    /// `results` member. Check the replacement session again after reconnecting
    /// before sending `results: true` on `callosum.presence_watch`.
    pub fn peer_announces_presence_result(&self) -> bool {
        self.peer_announces(FEATURE_PRESENCE_RESULT_V1)
    }

    /// Whether this session did the second key exchange (fed-wire §3.11), so
    /// that a recording of it stays closed even if X25519 is broken one day.
    /// The vault's `push.secrets_read` may only be called if this is true.
    /// Check the replacement session again after reconnecting: the computer
    /// may have been updated or have the exchange switched off meanwhile.
    pub fn is_quantum_safe(&self) -> bool {
        self.origin.negotiated.quantum_safe
    }

    fn peer_announces(&self, wanted: &str) -> bool {
        self.origin
            .negotiated
            .peer_offered_features
            .iter()
            .any(|feature| feature == wanted)
    }

    /// Copy the last catalog applied on this session, even after it closes.
    /// Returns `None` before the first catalog is applied or if the state is unavailable.
    pub fn applied_catalog(&self) -> Option<AppliedCatalog> {
        let ordered = {
            let state = self.origin.state.lock().ok()?;
            Arc::clone(&state.snapshot.as_ref()?.ordered)
        };
        Some((*ordered).clone())
    }

    /// Wait for an applied catalog newer than `after`, or pass `None` for the
    /// first available catalog. If a newer snapshot is already available it is
    /// returned immediately; intermediate generations can be skipped.
    ///
    /// Returns [`OriginCallError::SessionClosed`] when this session's transport
    /// closes. Hosts driving their own transport must report closure with
    /// [`Self::close`]. On a reconnecting link, select the replacement with
    /// [`crate::ReconnectingSession::session`] and wait again with `None`.
    pub async fn wait_for_catalog_change(
        &self,
        after: Option<u64>,
    ) -> Result<AppliedCatalog, OriginCallError> {
        loop {
            // Register before checking state so an apply or close cannot be missed.
            let changed = self.origin.catalog_changed.notified();
            let ordered = {
                let state = self
                    .origin
                    .state
                    .lock()
                    .map_err(|_| OriginCallError::StateUnavailable)?;
                if state.closed || self.handle.is_closed() {
                    return Err(OriginCallError::SessionClosed);
                }
                state
                    .snapshot
                    .as_ref()
                    .filter(|snapshot| after.is_none_or(|last| snapshot.ordered.generation > last))
                    .map(|snapshot| Arc::clone(&snapshot.ordered))
            };
            if let Some(ordered) = ordered {
                return Ok((*ordered).clone());
            }
            changed.await;
        }
    }

    pub(crate) fn start_rotation(&self) -> Result<(), OriginCallError> {
        let mut state = self
            .origin
            .state
            .lock()
            .map_err(|_| OriginCallError::StateUnavailable)?;
        self.watches.stop_admission();
        state.rotating = true;
        Ok(())
    }

    pub(crate) fn accepting_calls(&self) -> bool {
        !self.handle.is_closed()
            && self
                .origin
                .state
                .lock()
                .is_ok_and(|state| !state.closed && !state.rotating)
    }

    pub(crate) fn is_rotating(&self) -> bool {
        self.origin.state.lock().is_ok_and(|state| state.rotating)
    }

    pub(crate) async fn calls_drained(&self) -> Result<(), OriginCallError> {
        loop {
            if self
                .origin
                .live
                .lock()
                .map_err(|_| OriginCallError::StateUnavailable)?
                .is_empty()
            {
                return Ok(());
            }
            self.origin.live_changed.notified().await;
        }
    }

    /// Open a watch on this session, without automatic resubscription on loss.
    pub async fn open_watch(
        &self,
        module: &str,
        op: &str,
        body: Vec<u8>,
    ) -> Result<Watch, WatchError> {
        self.watches.open(module, op, body).await
    }

    /// Route a subscription reply from this session's reader. `false` indicates
    /// an unexpected header, subscription ID, or frame order.
    pub fn route_watch_reply(&self, frame: FedFrame) -> bool {
        self.watches.deliver(frame)
    }

    /// Apply a catalog frame received on this session. Returns `false` for a
    /// stale generation, including the first frame on a successor session.
    /// A rejected snapshot never makes the session ready for calls.
    /// If a snapshot arrives during installation, retain it and apply it on
    /// the returned session; keep routing status replies during installation.
    pub fn apply_catalog(&self, generation: u64, body: &[u8]) -> Result<bool, OriginCallError> {
        let snapshot = Snapshot::translate(generation, body, &self.origin.negotiated)
            .map_err(OriginCallError::InvalidCatalog)?;
        self.publish_catalog(snapshot)
    }

    pub(crate) fn publish_catalog(&self, snapshot: Snapshot) -> Result<bool, OriginCallError> {
        let wire = &self.origin;
        let generation = snapshot.generation;
        let highwater = {
            let state = wire
                .state
                .lock()
                .map_err(|_| OriginCallError::StateUnavailable)?;
            let lease = state
                .catalog_lease
                .as_ref()
                .ok_or(OriginCallError::SessionClosed)?;
            Arc::clone(&lease.highwater)
        };
        let mut highwater = highwater
            .lock()
            .map_err(|_| OriginCallError::StateUnavailable)?;
        if highwater.is_some_and(|last| generation <= last) {
            return Ok(false);
        }
        let ordered = Arc::new(snapshot.applied());
        let mut state = wire
            .state
            .lock()
            .map_err(|_| OriginCallError::StateUnavailable)?;
        if state.closed {
            return Err(OriginCallError::SessionClosed);
        }
        state.snapshot = Some(PublishedSnapshot {
            modules: snapshot.modules,
            ordered,
        });
        *highwater = Some(generation);
        drop(state);
        wire.catalog_changed.notify_waiters();
        Ok(true)
    }

    /// Route an authenticated `call_frame` from this session's reader. Only a
    /// matching terminal is consumed; progress and unsolicited frames are ignored.
    /// This hook does not wait on the store or decode reply bodies.
    pub fn route_call_reply(&self, frame: FedFrame) -> bool {
        let FedHeader::CallFrame {
            effect,
            kind,
            binary,
            last: true,
            body_omitted,
            ..
        } = frame.header
        else {
            return false;
        };
        if !matches!(kind, CallFrameKind::Response | CallFrameKind::Error) {
            return false;
        }
        self.origin
            .live
            .lock()
            .ok()
            .and_then(|mut live| live.remove(&effect))
            .is_some_and(|reply| {
                reply
                    .send(LiveReply {
                        terminal: Terminal {
                            kind,
                            binary,
                            body: frame.body,
                        },
                        body_omitted,
                    })
                    .is_ok()
            })
    }

    /// Say goodbye and wait until the session has ended. Without the goodbye,
    /// the computer takes the end for a lost connection.
    pub(crate) async fn leave(&self) {
        let _ = timeout(QUEUE_TIMEOUT, async {
            if self.handle.bye(SHUTDOWN_BYE).await.is_ok() {
                self.closed().await;
            }
        })
        .await;
    }

    /// Wait until [`Self::close`] was called.
    pub(crate) async fn closed(&self) {
        loop {
            // Register before checking, so the end cannot be missed.
            let changed = self.origin.catalog_changed.notified();
            if self.origin.state.lock().map_or(true, |state| state.closed) {
                return;
            }
            changed.await;
        }
    }

    /// Report transport loss after routing any final frames. Pure waiters fail;
    /// queued mutating calls can still receive settlements on a successor session.
    pub fn close(&self) {
        self.watches.close();
        self.handle.fence();
        if let Ok(mut state) = self.origin.state.lock() {
            state.closed = true;
            let retired = state.catalog_lease.take();
            drop(state);
            drop(retired);
        }
        self.origin.catalog_changed.notify_waiters();
        if let Ok(mut live) = self.origin.live.lock() {
            live.clear();
        }
    }
}

type RegisteredReply<T> = (ReplyRegistration<T>, oneshot::Receiver<T>);

struct ReplyRegistration<T> {
    map: Arc<ReplyMap<T>>,
    effect: EffectRef,
    changed: Option<Arc<Notify>>,
}

impl<T> ReplyRegistration<T> {
    fn register(
        map: &Arc<ReplyMap<T>>,
        effect: &EffectRef,
    ) -> Result<RegisteredReply<T>, OriginCallError> {
        use std::collections::hash_map::Entry;

        let mut entries = map.lock().map_err(|_| OriginCallError::StateUnavailable)?;
        let Entry::Vacant(slot) = entries.entry(effect.clone()) else {
            return Err(OriginCallError::StateUnavailable);
        };
        let (tx, rx) = oneshot::channel();
        slot.insert(tx);
        Ok((
            Self {
                map: Arc::clone(map),
                effect: effect.clone(),
                changed: None,
            },
            rx,
        ))
    }
}

impl<T> Drop for ReplyRegistration<T> {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.map.lock() {
            registry.remove(&self.effect);
        }
        if let Some(changed) = &self.changed {
            changed.notify_one();
        }
    }
}

pub(crate) struct SessionWaiters<O> {
    peer: String,
    recovered: Arc<RecoveryReplies>,
    /// Collects the changes that the computer is still working on. The
    /// coordinator asks about them again once the session is open.
    still_running: Arc<Mutex<Vec<EffectRef>>>,
    host: Option<O>,
}

impl<O> SessionWaiters<O> {
    pub(crate) fn new(
        peer: String,
        recovered: Arc<RecoveryReplies>,
        still_running: Arc<Mutex<Vec<EffectRef>>>,
        host: Option<O>,
    ) -> Self {
        Self {
            peer,
            recovered,
            still_running,
            host,
        }
    }
}

impl<O: RecoveryWaiters> RecoveryWaiters for SessionWaiters<O> {
    fn matches_peer(&self, peer: &str) -> bool {
        self.peer == peer
            && !self.recovered.is_poisoned()
            && self
                .host
                .as_ref()
                .is_none_or(|host| host.matches_peer(peer))
    }

    fn effects(&self) -> Vec<EffectRef> {
        let mut effects = self
            .host
            .as_ref()
            .map_or_else(Vec::new, RecoveryWaiters::effects);
        if let Ok(registry) = self.recovered.lock() {
            effects.extend(registry.keys().cloned());
        }
        effects.sort_unstable_by(|a, b| (&a.incarnation, a.seq).cmp(&(&b.incarnation, b.seq)));
        effects.dedup();
        effects
    }

    fn resolve_vacuous(&self, effect: &EffectRef) {
        if let Ok(mut registry) = self.recovered.lock() {
            registry.remove(effect);
        }
        if let Some(host) = &self.host {
            host.resolve_vacuous(effect);
        }
    }

    fn poison_epoch(&self, epoch: &str) {
        if let Some(host) = &self.host {
            host.poison_epoch(epoch);
        }
    }

    fn opens_poisoned_epochs(&self) -> bool {
        true
    }

    async fn keep_open(&self, effect: &EffectRef) -> bool {
        self.still_running.lock().is_ok_and(|mut running| {
            running.push(effect.clone());
            true
        })
    }

    async fn deliver(&self, effect: &EffectRef, settlement: RecoverySettlement) {
        let waiter = self
            .recovered
            .lock()
            .ok()
            .and_then(|mut registry| registry.remove(effect));
        if let Some(waiter) = waiter {
            let _ = waiter.send(settlement);
        } else if let Some(host) = &self.host {
            host.deliver(effect, settlement).await;
        }
    }
}

#[derive(Default)]
enum MutationHandoff {
    #[default]
    Pending,
    Expired,
    Queued(EffectRef),
}

impl MutationHandoff {
    fn expire(&mut self) -> Option<EffectRef> {
        match self {
            Self::Queued(effect) => Some(effect.clone()),
            _ => {
                *self = Self::Expired;
                None
            }
        }
    }
}

struct Request {
    surface: CallSurface,
    body: Vec<u8>,
    name: Option<String>,
    payload_len: Option<usize>,
    require_listed_mutation: bool,
}

impl Request {
    fn prepare(input: OriginRequest, max_body_bytes: u64) -> Result<Self, OriginCallError> {
        match input {
            OriginRequest::Unary { surface, body } => {
                if body.len() as u64 > max_body_bytes {
                    return Err(OriginCallError::BodyTooLarge);
                }
                let field = match surface {
                    CallSurface::Tool => "name",
                    CallSurface::Management => "method",
                    CallSurface::Unknown(_) => return Err(OriginCallError::SurfaceUnsupported),
                };
                let name = strict_json::parse(&body).ok().and_then(|doc| {
                    doc.get(field)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                });
                Ok(Self {
                    surface,
                    body,
                    name,
                    payload_len: None,
                    require_listed_mutation: false,
                })
            }
            OriginRequest::Framed { head, payload } => {
                const HEAD_MAX: usize = 65_536;
                if !(1..=HEAD_MAX).contains(&head.len()) {
                    return Err(OriginCallError::InvalidHead);
                }
                let len = 4usize
                    .saturating_add(head.len())
                    .saturating_add(payload.len());
                if len as u64 > max_body_bytes {
                    return Err(OriginCallError::BodyTooLarge);
                }
                let doc = strict_json::parse(&head).map_err(|_| OriginCallError::InvalidHead)?;
                let name = doc
                    .get("method")
                    .and_then(serde_json::Value::as_str)
                    .filter(|name| fed_core::profile::valid_operation_name(name))
                    .ok_or(OriginCallError::InvalidHead)?;
                if doc.get("preset").is_some()
                    || !doc.get("params").is_some_and(serde_json::Value::is_object)
                {
                    return Err(OriginCallError::InvalidHead);
                }
                let mut body = Vec::with_capacity(len);
                body.extend_from_slice(&(head.len() as u32).to_be_bytes());
                body.extend_from_slice(&head);
                body.extend_from_slice(&payload);
                Ok(Self {
                    surface: CallSurface::Management,
                    body,
                    name: Some(name.to_owned()),
                    payload_len: Some(payload.len()),
                    require_listed_mutation: false,
                })
            }
        }
    }

    fn validate(
        &self,
        wire: &OriginWire,
        state: &SessionState,
        module: &str,
        mutating: bool,
    ) -> Result<(), OriginCallError> {
        if state.closed {
            return Err(OriginCallError::SessionClosed);
        }
        let snapshot = state
            .snapshot
            .as_ref()
            .ok_or(OriginCallError::CatalogNotReady)?;
        let entry = snapshot.modules.get(module);
        let classification = entry.map_or(CallMutability::Unlisted, |entry| {
            classify_call(
                &self.surface,
                self.name.as_deref(),
                &entry.tool_modes,
                &entry.operation_kinds,
            )
        });
        // A departure needs explicit support, unlike a general mutation whose
        // catalog entry may simply be late. Recheck under the queue handoff lock.
        if self.require_listed_mutation
            && (classification != CallMutability::Mutating
                || entry
                    .zip(self.name.as_ref())
                    .is_some_and(|(entry, name)| entry.operation_delivery.contains_key(name)))
        {
            return Err(OriginCallError::NotMutating);
        }
        match (mutating, classification) {
            // An unlisted name is treated as a change (see `classify_call`).
            (false, CallMutability::Mutating | CallMutability::Unlisted) => {
                return Err(OriginCallError::MutationRequired)
            }
            (true, CallMutability::Pure) => return Err(OriginCallError::NotMutating),
            _ => {}
        }
        if let Some(len) = self.payload_len {
            if !wire.negotiated.peer_supports_framed_calls() {
                return Err(OriginCallError::FramingUnsupported);
            }
            let max = entry
                .zip(self.name.as_ref())
                .and_then(|(entry, name)| entry.payload_limits.get(name))
                .ok_or(OriginCallError::PayloadUnsupported)?;
            if len as u64 > *max {
                return Err(OriginCallError::PayloadTooLarge);
            }
        } else if self.surface == CallSurface::Management && !wire.negotiated.peer_supports_mgmt() {
            return Err(OriginCallError::SurfaceUnsupported);
        }
        Ok(())
    }

    fn header(
        &self,
        wire: &OriginWire,
        module: &str,
        effect: &EffectRef,
        mutating: bool,
        settled_before: Option<&EffectRef>,
        deadline_ms: u64,
    ) -> Vec<u8> {
        let negotiated = &wire.negotiated;
        let effects = negotiated.peer_supports_effects();
        let header = call_header(
            &effect.incarnation,
            effect.seq,
            module,
            (negotiated.peer_supports_mgmt() || effects).then_some(&self.surface),
            effects.then_some(mutating),
            settled_before.filter(|_| effects),
            deadline_ms,
        );
        if self.payload_len.is_none() {
            return header;
        }
        let mut value: serde_json::Value =
            serde_json::from_slice(&header).expect("locally encoded call header");
        value["framed"] = serde_json::Value::Bool(true);
        serde_json::to_vec(&value).expect("locally encoded call header")
    }
}

impl<S: ClientStore> ClientCoordinator<S> {
    /// Send an unframed pure call on this exact session and return its terminal.
    /// The name must be listed as pure in the peer's catalog; an unlisted name
    /// is refused with [`OriginCallError::MutationRequired`] and must be sent
    /// through the mutating entry point.
    ///
    /// `deadline_ms` is the time without an arriving answer: how long to wait
    /// for a computer that sends nothing. Give the patience you really want,
    /// for example 20 seconds, and use no timer of your own. Time doesn't count
    /// while a large frame arrives on the session, whether it is this answer or
    /// one that this answer has to wait behind. It counts again when nothing
    /// more of the frame comes for 5 seconds. One call can take 10 minutes
    /// longer than `deadline_ms` at most. The computer is told `deadline_ms` as
    /// the time in which the module has to finish.
    pub async fn call_unary(
        &self,
        session: &OriginSession,
        module: &str,
        surface: CallSurface,
        body: Vec<u8>,
        deadline_ms: u64,
    ) -> Result<Terminal, OriginCallError> {
        self.call_pure(
            session,
            module,
            OriginRequest::Unary { surface, body },
            deadline_ms,
        )
        .await
    }

    /// Send a pure framed management request to an operation with a payload
    /// declaration. The terminal bytes have no dependence on request framing.
    ///
    /// `deadline_ms` is the time without an arriving answer, as in
    /// [`Self::call_unary`].
    pub async fn call_framed(
        &self,
        session: &OriginSession,
        module: &str,
        head: Vec<u8>,
        payload: Vec<u8>,
        deadline_ms: u64,
    ) -> Result<Terminal, OriginCallError> {
        self.call_pure(
            session,
            module,
            OriginRequest::Framed { head, payload },
            deadline_ms,
        )
        .await
    }

    async fn call_pure(
        &self,
        session: &OriginSession,
        module: &str,
        input: OriginRequest,
        deadline_ms: u64,
    ) -> Result<Terminal, OriginCallError> {
        let (request, deadline) = self.prepare_call(session, module, input, deadline_ms, false)?;
        let answer_by = AnswerDeadline::new(deadline, session.handle.receive_clock());
        let effect = timeout_at(
            deadline,
            self.store_call(|store| {
                Ok(EffectRef {
                    incarnation: store.local_identity()?.incarnation,
                    seq: store.next_sequence()?,
                })
            }),
        )
        .await
        .map_err(|_| OriginCallError::Deadline)??;
        let header = request.header(&session.origin, module, &effect, false, None, deadline_ms);
        let (_registration, reply) = self
            .work
            .run_ordered(async {
                let room = reserve_room(&self.work, &session.handle, deadline).await?;
                Self::enqueue_call(
                    &self.work, session, module, &effect, request, header, room, deadline, None,
                )
            })
            .await??;
        let mut cancel = CancelPureOnDrop {
            runtime: Handle::current(),
            work: Arc::clone(&self.work),
            handle: session.handle.clone(),
            answer_by: answer_by.clone(),
            effect: Some(effect.clone()),
        };
        let reply = wait_reply(&self.work, answer_by, reply).await;
        cancel.effect = None;
        match reply {
            Ok(reply) if !reply.body_omitted => Ok(reply.terminal),
            Ok(_) => Err(OriginCallError::BodyOmitted),
            Err(error) => Err(error),
        }
        .map_err(|error| OriginCallError::OutcomeUnknown {
            effect,
            cause: UnknownCause::of(&error),
            may_have_effects: false,
            reason: error.to_string(),
        })
    }

    /// Log, send once, and settle a catalog-mutating request. If the answer is
    /// lost or the peer reports an interruption instead of a final result,
    /// wait for recovery on a successor connection until the call deadline,
    /// without resending the request. Recovery returns the recorded terminal,
    /// [`OriginCallError::NotSent`] if it proves the call did not run, or
    /// [`OriginCallError::OutcomeUnknown`] if it cannot establish the outcome.
    /// The terminal is returned only after its durable settlement.
    /// Use [`Self::call_mutating_with_verdict`] to also get the dispatch verdict.
    ///
    /// `order` says which earlier changes this one waits for. The wait counts
    /// against `deadline_ms`, and a change that runs out of time in it was never
    /// sent.
    ///
    /// `deadline_ms` is the time without an arriving answer, as in
    /// [`Self::call_unary`]; after a reconnect, the frames of the new session
    /// count.
    ///
    /// Once the request is queued, a deadline that passes gives
    /// [`OriginCallError::OutcomeUnknown`]. The library then goes on by itself,
    /// also if you drop this future: it waits up to 2 more seconds for the
    /// computer's answer and then asks for the outcome, again and again while the
    /// computer says that it still works on the change. The session stays, with
    /// its other calls and watches. A change that has to wait for this one is
    /// sent only when this one is settled, and its own deadline runs meanwhile.
    /// If the computer doesn't answer a question, the session closes, and the
    /// next connection goes on asking.
    pub async fn call_mutating(
        &self,
        session: &OriginSession,
        module: &str,
        input: OriginRequest,
        order: ChangeOrder,
        deadline_ms: u64,
    ) -> Result<Terminal, OriginCallError> {
        self.call_mutating_with_verdict(session, module, input, order, deadline_ms)
            .await
            .map(|(terminal, _)| terminal)
    }

    /// Like [`Self::call_mutating`], but also returns the dispatch verdict from
    /// durable settlement. If the answer is lost, a terminal recovered by the
    /// call deadline is returned with [`MutationVerdict::Ran`]. Without a terminal,
    /// recovery returns [`OriginCallError::NotSent`] only if it proves the call
    /// did not run, and [`OriginCallError::OutcomeUnknown`] otherwise.
    /// [`MutationVerdict::DidNotRun`] permits retrying the same change;
    /// [`MutationVerdict::Unknown`] never does. `order` and `deadline_ms` have
    /// the same meaning as in [`Self::call_mutating`].
    pub async fn call_mutating_with_verdict(
        &self,
        session: &OriginSession,
        module: &str,
        input: OriginRequest,
        order: ChangeOrder,
        deadline_ms: u64,
    ) -> Result<(Terminal, MutationVerdict), OriginCallError> {
        let prepared = self.prepare_call(session, module, input, deadline_ms, true)?;
        self.run_mutating_call(session, module, prepared, order, deadline_ms, None)
            .await
    }

    pub(crate) async fn call_listed_mutation_with_verdict(
        &self,
        session: &OriginSession,
        module: &str,
        input: OriginRequest,
        deadline_ms: u64,
        scope: &Arc<Work>,
    ) -> Result<(Terminal, MutationVerdict), OriginCallError> {
        let (mut request, deadline) =
            self.prepare_call(session, module, input, deadline_ms, true)?;
        request.require_listed_mutation = true;
        Self::validate_call(session, &request, module, true)?;
        self.run_mutating_call(
            session,
            module,
            (request, deadline),
            ChangeOrder::Now,
            deadline_ms,
            Some(scope),
        )
        .await
    }

    async fn run_mutating_call(
        &self,
        session: &OriginSession,
        module: &str,
        (request, deadline): (Request, Instant),
        order: ChangeOrder,
        deadline_ms: u64,
        scope: Option<&Arc<Work>>,
    ) -> Result<(Terminal, MutationVerdict), OriginCallError> {
        let answer_by = AnswerDeadline::new(deadline, session.handle.receive_clock());
        let slot = timeout_at(deadline, self.mutation_slot(session, order))
            .await
            .map_err(|_| OriginCallError::Deadline)?
            .map_err(refused_slot)?;
        let caller_cancelled = CancellationToken::new();
        let _notify_on_drop = caller_cancelled.clone().drop_guard();
        let (store, work) = (Arc::clone(&self.store), Arc::clone(&self.work));
        let installed = session.clone();
        let module = module.to_owned();
        let handoff = Arc::new(Mutex::new(MutationHandoff::default()));
        let task_handoff = Arc::clone(&handoff);
        let (report, reported) = oneshot::channel();
        // Recording can commit even after the caller drops its future. The task
        // owns the slot, and it settles locally if the frame isn't queued.
        let task = self.work.spawn_tracked_by(scope, async move {
            let session = installed;
            let queued = async {
                // Room comes first, so that no number and no row are used up for
                // a change that then can't be queued.
                let room = tokio::select! {
                    biased;
                    () = caller_cancelled.cancelled() => return Err(OriginCallError::NotSent),
                    room = reserve_room(&work, &session.handle, deadline) => room?,
                };
                // The session or its catalog may have changed during the waits.
                session.check_takes_changes().map_err(refused_slot)?;
                Self::validate_call(&session, &request, &module, true)?;
                let mut mutation = OriginMutation::record(
                    &store,
                    &work,
                    &session,
                    &slot,
                    module.clone(),
                    request.name.clone().unwrap_or_default(),
                )
                .await?;
                let effect = mutation.effect().clone();
                let recovered =
                    match ReplyRegistration::register(&session.origin.recovered, &effect) {
                        Ok(registration) => registration,
                        Err(error) => {
                            mutation.settle_never_written().await?;
                            return Err(error);
                        }
                    };
                let header = request.header(
                    &session.origin,
                    &module,
                    &effect,
                    true,
                    mutation.settled_before(),
                    deadline_ms,
                );
                let live = if caller_cancelled.is_cancelled() {
                    Err(OriginCallError::NotSent)
                } else {
                    Self::enqueue_call(
                        &work,
                        &session,
                        &module,
                        &effect,
                        request,
                        header,
                        room,
                        deadline,
                        Some(&task_handoff),
                    )
                };
                let live = match live {
                    Ok(result) => result,
                    Err(error) => {
                        drop(recovered);
                        mutation.settle_never_written().await?;
                        return Err(error);
                    }
                };
                mutation.mark_queued();
                Ok(QueuedMutation {
                    session: session.clone(),
                    work: Arc::clone(&work),
                    mutation,
                    answer_by,
                    caller_cancelled,
                    live,
                    recovered,
                })
            }
            .await;
            // The frame is queued, or never will be: the next change may send.
            drop(slot);
            match queued {
                Err(error) => {
                    let _ = report.send(Err(error));
                    Ok(())
                }
                // The caller is answered through `report`, at its deadline at
                // the latest. The task goes on until the row is settled or left
                // to the next connection.
                Ok(queued) => work
                    .run_origin_task(queued.finish(report))
                    .await
                    .inspect_err(|_| {
                        // Nothing on this session settles the row any more.
                        if !work.is_stopped() {
                            session.close();
                        }
                    }),
            }
        });
        let ended = async {
            let task = task?;
            if let Ok(result) = reported.await {
                return Ok(result);
            }
            // The task failed before it could answer.
            Err(match task.await {
                Ok(Err(error)) => error,
                Err(error) => CoordinatorError::TaskFailed(error),
                Ok(Ok(())) => CoordinatorError::InvalidMutationState,
            })
        };
        tokio::pin!(ended);
        let ended = match timeout_at(deadline, &mut ended).await {
            Ok(ended) => ended,
            Err(_) => {
                {
                    // As below: only a readable handoff may report `Deadline`.
                    let Ok(mut handoff) = handoff.lock() else {
                        return Err(OriginCallError::StateUnavailable);
                    };
                    if handoff.expire().is_none() {
                        return Err(OriginCallError::Deadline);
                    }
                }
                // The request is queued. Its task knows whether an answer is
                // still arriving, also after a reconnect, and reports at the
                // right time.
                ended.await
            }
        };
        match ended {
            Ok(result) => result,
            Err(error) => {
                if !self.work.is_stopped() {
                    session.close();
                }
                // The handoff lock decides whether the caller may be told the
                // change was never queued. A poisoned lock proves nothing, so
                // refuse rather than report it unwritten; the durable row stays
                // for recovery.
                let Ok(mut handoff) = handoff.lock() else {
                    return Err(OriginCallError::StateUnavailable);
                };
                let error = OriginCallError::from(error);
                Err(match handoff.expire() {
                    Some(effect) => unknown_mutation(effect, UnknownCause::of(&error), &error),
                    None => error,
                })
            }
        }
    }

    fn prepare_call(
        &self,
        session: &OriginSession,
        module: &str,
        input: OriginRequest,
        deadline_ms: u64,
        mutating: bool,
    ) -> Result<(Request, Instant), OriginCallError> {
        self.check_session_owner(session)?;
        use fed_core::profile::{MAX_DEADLINE_MS, MIN_DEADLINE_MS};
        if !(MIN_DEADLINE_MS..=MAX_DEADLINE_MS).contains(&deadline_ms) {
            return Err(OriginCallError::InvalidDeadline);
        }
        let deadline = Instant::now() + Duration::from_millis(deadline_ms);
        let wire = &session.origin;
        {
            let state = wire
                .state
                .lock()
                .map_err(|_| OriginCallError::StateUnavailable)?;
            if state.closed || state.rotating || session.handle.is_closed() {
                return Err(OriginCallError::SessionClosed);
            }
            if state.snapshot.is_none() {
                return Err(OriginCallError::CatalogNotReady);
            }
        }
        let request = Request::prepare(input, wire.negotiated.peer_max_body_bytes)?;
        Self::validate_call(session, &request, module, mutating)?;
        Ok((request, deadline))
    }

    fn validate_call(
        session: &OriginSession,
        request: &Request,
        module: &str,
        mutating: bool,
    ) -> Result<(), OriginCallError> {
        let state = session
            .origin
            .state
            .lock()
            .map_err(|_| OriginCallError::StateUnavailable)?;
        if state.rotating {
            return Err(OriginCallError::SessionClosed);
        }
        request.validate(&session.origin, &state, module, mutating)
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_call(
        work: &Work,
        session: &OriginSession,
        module: &str,
        effect: &EffectRef,
        request: Request,
        header_json: Vec<u8>,
        room: SessionSendPermit<'_>,
        deadline: Instant,
        handoff: Option<&Mutex<MutationHandoff>>,
    ) -> Result<RegisteredReply<LiveReply>, OriginCallError> {
        let wire = &session.origin;
        // Publication and enqueue share the state lock so a request that
        // waited for queue space is validated against the latest catalog.
        let state = wire
            .state
            .lock()
            .map_err(|_| OriginCallError::StateUnavailable)?;
        if work.is_stopped() {
            return Err(CoordinatorError::Stopped.into());
        }
        // Expiry and queue handoff share this short lock. The caller must
        // never be told it expired unwritten while the worker queues bytes.
        let mut handoff = handoff
            .map(|state| state.lock().map_err(|_| OriginCallError::StateUnavailable))
            .transpose()?;
        if Instant::now() >= deadline
            || matches!(handoff.as_deref(), Some(MutationHandoff::Expired))
        {
            return Err(OriginCallError::Deadline);
        }
        if state.rotating {
            return Err(OriginCallError::SessionClosed);
        }
        request.validate(wire, &state, module, handoff.is_some())?;
        let mut waiter = ReplyRegistration::register(&wire.live, effect)?;
        waiter.0.changed = Some(Arc::clone(&wire.live_changed));
        room.send(OutboundFrame {
            header_json,
            body: request.body,
        })
        .map_err(|error| match error {
            SessionSendError::Closed => OriginCallError::SessionClosed,
            error => CoordinatorError::Send(error).into(),
        })?;
        if let Some(handoff) = handoff.as_deref_mut() {
            *handoff = MutationHandoff::Queued(effect.clone());
        }
        Ok(waiter)
    }
}

/// Wait for room in the session's send queue.
async fn reserve_room<'a>(
    work: &Work,
    handle: &'a SessionHandle,
    deadline: Instant,
) -> Result<SessionSendPermit<'a>, OriginCallError> {
    let queue_deadline = (Instant::now() + QUEUE_TIMEOUT).min(deadline);
    tokio::select! {
        biased;
        () = work.stopping() => Err(CoordinatorError::Stopped.into()),
        reserved = timeout_at(queue_deadline, handle.reserve_send()) => reserved
            .map_err(|_| if queue_deadline == deadline {
                OriginCallError::Deadline
            } else {
                CoordinatorError::WriteTimedOut.into()
            })?
            .map_err(|_| OriginCallError::SessionClosed),
    }
}

/// The caller's error for a change that didn't get a slot and was never sent.
fn refused_slot(error: CoordinatorError) -> OriginCallError {
    match error {
        CoordinatorError::Recovery(crate::ReconcileResult::SessionClosed) => {
            OriginCallError::SessionClosed
        }
        error => error.into(),
    }
}

struct CancelPureOnDrop {
    runtime: Handle,
    work: Arc<Work>,
    handle: SessionHandle,
    answer_by: AnswerDeadline,
    effect: Option<EffectRef>,
}

impl Drop for CancelPureOnDrop {
    fn drop(&mut self) {
        if let Some(effect) = self.effect.take() {
            let _runtime = self.runtime.enter();
            let work = Arc::clone(&self.work);
            let handle = self.handle.clone();
            let answer_by = self.answer_by.clone();
            let _ = self.work.spawn(async move {
                send_call_cancel(&work, &handle, &effect, answer_by).await;
            });
        }
    }
}

struct QueuedMutation<S> {
    session: OriginSession,
    work: Arc<Work>,
    mutation: OriginMutation<S>,
    answer_by: AnswerDeadline,
    caller_cancelled: CancellationToken,
    live: RegisteredReply<LiveReply>,
    recovered: RegisteredReply<RecoverySettlement>,
}

type ChangeResult = Result<(Terminal, MutationVerdict), OriginCallError>;

/// The caller of a queued change. It hears the result once, at its deadline at
/// the latest; the change itself is followed up for longer.
struct Caller {
    report: Option<oneshot::Sender<ChangeResult>>,
    effect: EffectRef,
    answer_by: AnswerDeadline,
}

impl Caller {
    fn waits(&self) -> bool {
        self.report.is_some()
    }

    fn answer(&mut self, result: impl FnOnce(EffectRef) -> ChangeResult) {
        if let Some(report) = self.report.take() {
            // A caller that dropped the call wants no answer.
            let _ = report.send(result(self.effect.clone()));
        }
    }

    fn unknown(&mut self, error: &OriginCallError) {
        self.unknown_because(UnknownCause::of(error), error);
    }

    fn unknown_because(&mut self, cause: UnknownCause, error: &OriginCallError) {
        self.answer(|effect| Err(unknown_mutation(effect, cause, error)));
    }

    fn settled(&mut self, settlement: RecoverySettlement) {
        self.answer(|effect| recovered_outcome(effect, settlement));
    }

    /// Run `settling` to its end. If the deadline passes meanwhile, tell the
    /// caller and go on.
    ///
    /// `None` leaves the row to the next connection. That happens only after
    /// the deadline, when the session is rotating or the coordinator stops. The
    /// end of the session ends `settling` itself, which may still save an answer
    /// that arrived before.
    async fn follow_up<T>(
        &mut self,
        session: &OriginSession,
        work: &Work,
        settling: impl Future<Output = T>,
    ) -> Option<T> {
        tokio::pin!(settling);
        if self.waits() {
            if let Some(done) = self.answer_by.limit(&mut settling).await {
                return Some(done);
            }
            self.unknown(&OriginCallError::Deadline);
            if session.is_rotating() {
                return None;
            }
        }
        tokio::select! {
            biased;
            done = &mut settling => Some(done),
            () = work.stopping() => None,
        }
    }
}

impl<S: ClientStore> QueuedMutation<S> {
    /// Settle the change, and hold its place in the peer's lane until then,
    /// however long it runs. Only if this session can't settle it, the session
    /// ends and the recovery of the next one does.
    async fn finish(self, report: oneshot::Sender<ChangeResult>) {
        let Self {
            session,
            work,
            mut mutation,
            answer_by,
            caller_cancelled,
            live,
            recovered,
        } = self;
        let effect = mutation.effect().clone();
        let mut caller = Caller {
            report: Some(report),
            effect: effect.clone(),
            answer_by: answer_by.clone(),
        };
        let (live_registration, mut live) = live;
        let (_recovery_registration, recovered) = recovered;
        let mut received = {
            let reply = wait_reply(&work, answer_by.clone(), &mut live);
            tokio::pin!(reply);
            tokio::select! {
                biased;
                result = &mut reply => result,
                () = caller_cancelled.cancelled() => {
                    // Queue at most one cancellation, but never delay a terminal
                    // or the deadline by waiting for queue space.
                    tokio::select! {
                        biased;
                        result = &mut reply => result,
                        () = send_call_cancel(&work, &session.handle, &effect, answer_by.clone()) => reply.await,
                    }
                }
            }
        };
        if matches!(received, Err(OriginCallError::Deadline)) {
            caller.unknown(&OriginCallError::Deadline);
            if session.is_rotating() {
                return;
            }
            let late = AnswerDeadline::new(
                Instant::now() + LATE_ANSWER_WAIT,
                session.handle.receive_clock(),
            );
            received = wait_reply(&work, late, &mut live).await;
        }
        let ask = match received {
            Ok(reply) => {
                let advisory = if reply.body_omitted || !reply.terminal.binary {
                    crate::nonsettling_terminal(
                        reply.terminal.kind,
                        &reply.terminal.body,
                        reply.body_omitted,
                    )
                } else {
                    None
                };
                if advisory.is_none() {
                    if reply.terminal.binary && reply.terminal.kind == CallFrameKind::Error {
                        tracing::warn!(target: "fed_client", incarnation = %effect.incarnation, seq = effect.seq,
                            "binary error terminal cannot prove the mutation outcome");
                    }
                    let settling = mutation.settle_live(reply.terminal, reply.body_omitted);
                    match caller.follow_up(&session, &work, settling).await {
                        Some(Ok(result)) => caller.answer(|_| Ok(result)),
                        Some(Err(error)) => {
                            if !work.is_stopped() {
                                session.close();
                            }
                            caller.unknown(&error.into());
                        }
                        None => {}
                    }
                    return;
                }
                crate::settles_on_live_session(
                    reply.terminal.kind,
                    &reply.terminal.body,
                    reply.body_omitted,
                )
            }
            // A miss still proves that the change never ran: the peer reads the
            // frames of a session in order and records a call before it reads
            // the next frame. It can answer questions out of order only before
            // its first catalog, and no call is sent before that.
            Err(OriginCallError::Deadline) => true,
            Err(OriginCallError::SessionClosed) => false,
            Err(error) => {
                caller.unknown(&error);
                return;
            }
        };
        if ask {
            let asked = Asked::NotYet(live_registration);
            let settling = mutation.reconcile_live(&session.origin.pending, asked);
            match caller.follow_up(&session, &work, settling).await {
                Some(Ok(settlement)) => return caller.settled(settlement),
                Some(Err(unsettled)) => mutation = *unsettled,
                None => return,
            }
        }
        // During shutdown the driver owns the farewell; fencing here would cut
        // off its pending bye.
        if work.is_stopped() {
            return caller.unknown(&CoordinatorError::Stopped.into());
        }
        // Revoke this exact transport before letting go of the place. A session
        // that rotates takes no more changes, and its successor settles the row.
        if caller.waits() || !session.is_rotating() {
            session.close();
        }
        // Recovery needs all places of the lane to settle the row.
        drop(mutation);
        if !caller.waits() {
            return;
        }
        // From here on the caller's time runs out because the connection did.
        if answer_by.has_passed() {
            let error = OriginCallError::Deadline;
            return caller.unknown_because(UnknownCause::ConnectionEnded, &error);
        }
        // The next connection takes over this call and answers only once it has
        // asked the peer for the call's recorded outcome and saved it. A closed
        // transport by itself proves nothing about whether the call ran.
        let result = tokio::select! {
            biased;
            // The row has been left to recovery. A dropped caller no longer
            // needs this waiter to stay alive until a successor or its deadline.
            () = caller_cancelled.cancelled() => return,
            result = wait_recovered(&session, &work, answer_by, recovered) => result,
        };
        match result {
            Ok(settlement) => caller.settled(settlement),
            Err(error @ OriginCallError::Deadline) => {
                let cause = if session.has_open_successor() {
                    UnknownCause::DeadlinePassed
                } else {
                    UnknownCause::ConnectionEnded
                };
                caller.unknown_because(cause, &error);
            }
            Err(error) => caller.unknown(&error),
        }
    }
}

/// The caller's result for a mutation that recovery settled, on the live
/// session or after a reconnect.
fn recovered_outcome(effect: EffectRef, settlement: RecoverySettlement) -> ChangeResult {
    match settlement {
        RecoverySettlement::Recorded { kind, binary, body } => {
            Ok((Terminal { kind, binary, body }, MutationVerdict::Ran))
        }
        RecoverySettlement::NotSent => Err(OriginCallError::NotSent),
        RecoverySettlement::Ambiguous => Err(unknown_mutation(
            effect,
            UnknownCause::NobodyKnows,
            &OriginCallError::Ambiguous,
        )),
        RecoverySettlement::LeftOut { kind } => {
            let ended = match kind {
                CallFrameKind::Error => "with an error",
                _ => "without an error",
            };
            let reason = format!(
                "the change ran and ended {ended}, but its answer is longer than this device allows"
            );
            let cause = UnknownCause::AnswerLeftOut;
            Err(unknown_mutation(effect, cause, &reason))
        }
        RecoverySettlement::AnswerGone { kind } => {
            let ended = match kind {
                Some(CallFrameKind::Error) => " and ended with an error",
                Some(_) => " and ended without an error",
                None => "",
            };
            let reason = format!("the change ran{ended}, but this device doesn't keep its answer");
            let cause = UnknownCause::AnswerLeftOut;
            Err(unknown_mutation(effect, cause, &reason))
        }
    }
}

fn unknown_mutation(
    effect: EffectRef,
    cause: UnknownCause,
    error: &dyn fmt::Display,
) -> OriginCallError {
    let reason = error.to_string();
    tracing::warn!(target: "fed_client", incarnation = %effect.incarnation, seq = effect.seq, detail = %reason, "mutation outcome unknown");
    OriginCallError::OutcomeUnknown {
        effect,
        cause,
        may_have_effects: true,
        reason,
    }
}

async fn send_call_cancel(
    work: &Work,
    handle: &SessionHandle,
    effect: &EffectRef,
    mut answer_by: AnswerDeadline,
) {
    if !answer_by.has_passed() {
        let frame = OutboundFrame {
            header_json: call_cancel_header(&effect.incarnation, effect.seq),
            body: Vec::new(),
        };
        tokio::select! {
            biased;
            () = work.stopping() => {},
            _ = answer_by.limit(timeout(QUEUE_TIMEOUT, handle.send(frame))) => {},
        }
    }
}

async fn wait_reply<T>(
    work: &Work,
    mut answer_by: AnswerDeadline,
    reply: impl Future<Output = Result<T, oneshot::error::RecvError>>,
) -> Result<T, OriginCallError> {
    tokio::select! {
        biased;
        () = work.stopping() => Err(CoordinatorError::Stopped.into()),
        result = answer_by.limit(reply) => result
            .ok_or(OriginCallError::Deadline)?
            .map_err(|_| OriginCallError::SessionClosed),
    }
}

/// Wait for an outcome that recovery asks for on a later session. Frames that
/// arrive on that session can hold the outcome up, so the wait goes on with the
/// clock of each new session.
async fn wait_recovered(
    session: &OriginSession,
    work: &Work,
    mut answer_by: AnswerDeadline,
    mut recovered: oneshot::Receiver<RecoverySettlement>,
) -> Result<RecoverySettlement, OriginCallError> {
    let mut sessions = session.recovery_clock();
    loop {
        if let Some(clock) = &*sessions.borrow_and_update() {
            answer_by.follow(clock);
        }
        tokio::select! {
            biased;
            result = wait_reply(work, answer_by.clone(), &mut recovered) => return result,
            Ok(()) = sessions.changed() => {}
        }
    }
}
