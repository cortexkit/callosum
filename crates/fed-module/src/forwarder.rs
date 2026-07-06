//! Serving-side call forwarder (fed-wire §8): the exposure boundary.
//!
//! Owns everything between an inbound `call` fed-frame and the single
//! terminal `call_frame` it produces: surface-specific strict body parse +
//! re-serialize (§8.1/§8.3), per-call exposure enforcement against the live
//! profile, duplicate-effect refusal (§8.2), `max_in_flight` admission (§8.7),
//! deadline/cancel with the terminal-winner rule (§8.4), audit rows, and the
//! two-layer error taxonomy (§8.5).
//!
//! Local dispatch is behind [`LocalDispatch`] so every rule here is provable
//! against a scripted fake; the production impl wraps `SubcConsumer` and adds
//! no semantics.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use fed_core::{
    frame::{CallSurface, EffectRef},
    profile::{valid_operation_name, Peer},
};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

use crate::store::{AuditEvent, FedStore};

/// Settled-effect memory per peer (fed-wire §8.2): bounded ring, not a ledger.
const SETTLED_RING: usize = 4096;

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
    fn exposed(&self, peer: &Peer, module: &str, name: &str) -> bool;
}

/// The v1 tool-call surface.
pub struct ToolSurface;

impl SurfaceDispatch for ToolSurface {
    fn canonicalize(&self, body: &[u8]) -> Result<CanonicalCall, String> {
        canonicalize_call_body(body)
    }

    fn exposed(&self, peer: &Peer, module: &str, name: &str) -> bool {
        peer.exposes_tool(module, name)
    }
}

/// The management-call surface (`{method, params}` in fed-wire §8.3).
pub struct ManagementSurface;

impl SurfaceDispatch for ManagementSurface {
    fn canonicalize(&self, body: &[u8]) -> Result<CanonicalCall, String> {
        canonicalize_management_body(body)
    }

    fn exposed(&self, peer: &Peer, module: &str, name: &str) -> bool {
        peer.exposes_operation(module, name)
    }
}

/// Outcome of a local loopback dispatch, classified by the production
/// wrapper (fed-wire §8.5 taxonomy).
#[derive(Debug, Clone)]
pub enum DispatchOutcome {
    /// The module answered; bytes relay verbatim as `k:"response"`.
    Response(Vec<u8>),
    /// The module emitted an Error frame; its `ErrorBody` bytes relay
    /// verbatim as `k:"error"` (never rewrapped, §8.5).
    ModuleError(Vec<u8>),
    /// Pre-dispatch local failure, module down/unroutable class. The detail
    /// stays in local logs; the wire gets sanitized `fed_target_unavailable`.
    Unavailable(String),
    /// Anything else local. Sanitized to `fed_internal`.
    Internal(String),
}

/// The loopback dispatch the forwarder drives. One call = one unary route
/// use (subscriptions are refused at the ORIGIN in phase 1, §8.1 — they
/// never reach a serving forwarder).
#[async_trait::async_trait]
pub trait LocalDispatch: Send + Sync + 'static {
    /// Execute the (already exposure-checked, canonicalized) body against
    /// the local module. Cancellation of the returned future MUST be safe:
    /// the forwarder drops it on deadline/cancel/shutdown and relays a
    /// loopback CANCEL through [`LocalDispatch::cancel`].
    async fn call(&self, module: &str, surface: CallSurfaceKind, body: Vec<u8>) -> DispatchOutcome;

    /// Best-effort loopback CANCEL for an abandoned dispatch (§8.4).
    async fn cancel(&self, module: &str);
}

/// Ledger admission decision for one inbound call (fed-wire §8.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionDecision {
    Admit,
    Refuse { code: &'static str, message: String },
    ReplayRecorded { kind: &'static str, body: Vec<u8> },
}

/// Ledger admission seam for inbound calls.
///
/// Implementations are called while the forwarder holds its admission lock, so
/// they must stay non-blocking and avoid async work.
pub trait EffectAdmission: Send + Sync + 'static {
    /// Called before dispatch. Returns Admit, or a typed refusal, or a
    /// recorded terminal to replay for a dedup hit.
    fn admit(&self, peer_fp: &str, call: &InboundCall) -> AdmissionDecision;

    /// Called when an admitted effect reaches a terminal the forwarder will
    /// emit on the wire.
    fn settle(&self, peer_fp: &str, effect: &EffectRef, outcome_kind: &str, body: &[u8]);
}

/// Admission backed by the existing per-peer settled ring, unchanged from the current behavior.
pub struct RingAdmission {
    settled: StdMutex<EffectState>,
}

struct EffectState {
    settled: VecDeque<EffectRef>,
}

impl RingAdmission {
    pub fn new() -> Self {
        Self {
            settled: StdMutex::new(EffectState {
                settled: VecDeque::with_capacity(SETTLED_RING),
            }),
        }
    }
}

impl Default for RingAdmission {
    fn default() -> Self {
        Self::new()
    }
}

impl EffectAdmission for RingAdmission {
    fn admit(&self, _peer_fp: &str, call: &InboundCall) -> AdmissionDecision {
        let state = self.settled.lock().unwrap_or_else(|p| p.into_inner());
        if state.settled.contains(&call.effect) {
            AdmissionDecision::Refuse {
                code: "fed_duplicate_effect",
                message: "effect id already used".to_string(),
            }
        } else {
            AdmissionDecision::Admit
        }
    }

    fn settle(&self, _peer_fp: &str, effect: &EffectRef, _outcome_kind: &str, _body: &[u8]) {
        let mut state = self.settled.lock().unwrap_or_else(|p| p.into_inner());
        if state.settled.contains(effect) {
            return;
        }
        if state.settled.len() == SETTLED_RING {
            state.settled.pop_front();
        }
        state.settled.push_back(effect.clone());
    }
}

/// One terminal (or, later, interim) frame the forwarder asks the session
/// layer to send. `kind`/`binary`/`last` map onto the §8.5 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundCallFrame {
    pub effect: EffectRef,
    pub kind: &'static str,
    pub body: Vec<u8>,
}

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
        }
    }
}

/// Per-peer forwarder: one exists per authenticated peer, shared across that
/// peer's concurrent sessions (§8.2 duplicate scope is the PEER, not the
/// session).
pub struct Forwarder<D, A = RingAdmission> {
    dispatch: Arc<D>,
    admission: Arc<A>,
    store: Arc<FedStore>,
    peer_fingerprint: String,
    max_in_flight: usize,
    /// One lock keeps duplicate checks, settled-ring updates, and in-flight
    /// registration atomic with respect to one another.
    state: Arc<Mutex<ForwarderState>>,
    out: mpsc::Sender<OutboundCallFrame>,
    shutdown: CancellationToken,
}

struct ForwarderState {
    in_flight: HashMap<EffectRef, CancellationToken>,
}

/// An inbound `call` as the session layer hands it over.
#[derive(Debug)]
pub struct InboundCall {
    pub effect: EffectRef,
    pub module: String,
    pub surface: CallSurface,
    pub mutating: Option<bool>,
    pub peer_mgmt_v1: bool,
    pub deadline_ms: u64,
    pub body: Vec<u8>,
}

impl<D: LocalDispatch, A: EffectAdmission> Forwarder<D, A> {
    pub fn new(
        dispatch: Arc<D>,
        admission: Arc<A>,
        store: Arc<FedStore>,
        peer_fingerprint: String,
        max_in_flight: usize,
        out: mpsc::Sender<OutboundCallFrame>,
    ) -> Self {
        Self {
            dispatch,
            admission,
            store,
            peer_fingerprint,
            max_in_flight,
            state: Arc::new(Mutex::new(ForwarderState {
                in_flight: HashMap::new(),
            })),
            out,
            shutdown: CancellationToken::new(),
        }
    }

    /// Handle one inbound `call`. Admission (duplicate/busy/exposure) is
    /// decided inline; an admitted call spawns its dispatch task and returns.
    ///
    /// `peer` is the live profile entry for the session's authenticated key —
    /// looked up per call, never cached across profile reloads (§8.3).
    pub async fn on_call(&self, peer: &Peer, call: InboundCall) {
        let effect = call.effect.clone();

        // Admission under one lock: duplicate checks, settled-ring answers,
        // and in-flight registration are atomic.
        let cancel = {
            let mut state = self.state.lock().await;
            if state.in_flight.contains_key(&effect) {
                drop(state);
                self.refuse(
                    &effect,
                    &call,
                    "fed_duplicate_effect",
                    "effect id already used",
                )
                .await;
                return;
            }
            match self.admission.admit(&self.peer_fingerprint, &call) {
                AdmissionDecision::Admit => {}
                AdmissionDecision::Refuse { code, message } => {
                    drop(state);
                    self.refuse(&effect, &call, code, &message).await;
                    return;
                }
                AdmissionDecision::ReplayRecorded { kind, body } => {
                    drop(state);
                    self.replay_recorded(&effect, &call, kind, body).await;
                    return;
                }
            }
            if state.in_flight.len() >= self.max_in_flight {
                drop(state);
                self.refuse(&effect, &call, "fed_busy", "max_in_flight reached")
                    .await;
                return;
            }
            let cancel = CancellationToken::new();
            state.in_flight.insert(effect.clone(), cancel.clone());
            cancel
        };

        let tool_surface = ToolSurface;
        let management_surface = ManagementSurface;
        let (surface_kind, surface): (CallSurfaceKind, &dyn SurfaceDispatch) = match &call.surface {
            CallSurface::Tool => (CallSurfaceKind::Tool, &tool_surface),
            CallSurface::Management => {
                if !call.peer_mgmt_v1 {
                    self.settle_refused(
                        &effect,
                        &call,
                        "fed_bad_call",
                        "management surface requires mgmt-v1",
                    )
                    .await;
                    return;
                }
                (CallSurfaceKind::Management, &management_surface)
            }
            CallSurface::Unknown(raw) => {
                self.settle_refused(
                    &effect,
                    &call,
                    "fed_bad_call",
                    &format!("unknown call surface '{raw}'"),
                )
                .await;
                return;
            }
        };

        // §8.3: strict parse → exposure check → re-serialize. All before any
        // loopback contact.
        let canonical = match surface.canonicalize(&call.body) {
            Ok(c) => c,
            Err(msg) => {
                self.settle_refused(&effect, &call, "fed_bad_call", &msg)
                    .await;
                return;
            }
        };

        if !peer.exposed_modules().contains(call.module.as_str()) {
            self.settle_refused(
                &effect,
                &call,
                "fed_unknown_module",
                &format!("module '{}' is not exposed to this peer", call.module),
            )
            .await;
            return;
        }
        if !surface.exposed(peer, &call.module, &canonical.name) {
            self.settle_refused(
                &effect,
                &call,
                "fed_not_exposed",
                &format!(
                    "{} '{}' on module '{}' is not exposed to this peer",
                    surface_kind.exposure_axis(),
                    canonical.name,
                    call.module
                ),
            )
            .await;
            return;
        }

        // Admitted: audit the allow, then dispatch in a task owning the
        // terminal-winner select (§8.4 — one serialized settlement path per
        // effect BY CONSTRUCTION: only this task emits its terminal).
        self.audit(
            &effect,
            &call.module,
            &canonical.name,
            "allowed",
            None,
            None,
        );

        let dispatch = Arc::clone(&self.dispatch);
        let admission = Arc::clone(&self.admission);
        let state = Arc::clone(&self.state);
        let out = self.out.clone();
        let shutdown = self.shutdown.clone();
        let store = Arc::clone(&self.store);
        let peer_fingerprint = self.peer_fingerprint.clone();
        let module = call.module.clone();
        let call_name = canonical.name.clone();
        let deadline = Duration::from_millis(call.deadline_ms);
        let started = std::time::Instant::now();

        tokio::spawn(async move {
            let outcome = tokio::select! {
                // Winner 1: the module's own terminal.
                outcome = dispatch.call(&module, surface_kind, canonical.bytes) => TerminalChoice::Dispatched(outcome),
                // Winner 2: deadline expiry.
                () = tokio::time::sleep(deadline) => TerminalChoice::Deadline,
                // Winner 3: cancel-abort (call_cancel or partition teardown).
                () = cancel.cancelled() => TerminalChoice::Cancelled,
                // Winner 4: forwarder shutdown.
                () = shutdown.cancelled() => TerminalChoice::Shutdown,
            };

            let (frame, outcome_code) = match outcome {
                TerminalChoice::Dispatched(DispatchOutcome::Response(bytes)) => (
                    OutboundCallFrame {
                        effect: effect.clone(),
                        kind: "response",
                        body: bytes,
                    },
                    "response",
                ),
                TerminalChoice::Dispatched(DispatchOutcome::ModuleError(bytes)) => (
                    // Verbatim relay: the module's ErrorBody bytes untouched.
                    OutboundCallFrame {
                        effect: effect.clone(),
                        kind: "error",
                        body: bytes,
                    },
                    "module_error",
                ),
                TerminalChoice::Dispatched(DispatchOutcome::Unavailable(detail)) => {
                    // Sanitized (§8.5): detail is logged locally, never relayed.
                    log::warn!("dispatch unavailable for {module}: {detail}");
                    (
                        OutboundCallFrame::error(
                            &effect,
                            "fed_target_unavailable",
                            "target module is unavailable",
                        ),
                        "fed_target_unavailable",
                    )
                }
                TerminalChoice::Dispatched(DispatchOutcome::Internal(detail)) => {
                    log::warn!("dispatch internal failure for {module}: {detail}");
                    (
                        OutboundCallFrame::error(&effect, "fed_internal", "internal error"),
                        "fed_internal",
                    )
                }
                TerminalChoice::Deadline => {
                    // The dispatch future was dropped by select; relay a
                    // loopback CANCEL for the abandoned corr (§8.4).
                    dispatch.cancel(&module).await;
                    (
                        OutboundCallFrame::error(&effect, "fed_deadline", "deadline exceeded"),
                        "fed_deadline",
                    )
                }
                TerminalChoice::Cancelled => {
                    dispatch.cancel(&module).await;
                    (
                        OutboundCallFrame::error(&effect, "fed_cancelled", "cancelled"),
                        "fed_cancelled",
                    )
                }
                TerminalChoice::Shutdown => {
                    dispatch.cancel(&module).await;
                    (
                        OutboundCallFrame::error(&effect, "fed_shutdown", "serving side closing"),
                        "fed_shutdown",
                    )
                }
            };

            // Settle before emitting: once the terminal is on the queue the
            // effect is history; anything later for it is dropped upstream.
            let mut forwarder_state = state.lock().await;
            if forwarder_state.in_flight.remove(&effect).is_some() {
                admission.settle(&peer_fingerprint, &effect, frame.kind, &frame.body);
            }
            drop(forwarder_state);

            let duration_ms = started.elapsed().as_millis() as u64;
            append_settled_audit(
                &store,
                &peer_fingerprint,
                &effect,
                &module,
                &call_name,
                outcome_code,
                duration_ms,
            );

            let _ = out.send(frame).await;
        });
    }

    /// Best-effort cancel (§8.6): flip the in-flight token; unknown/settled
    /// effects are a no-op, never an error.
    pub async fn on_cancel(&self, effect: &EffectRef) {
        let state = self.state.lock().await;
        if let Some(token) = state.in_flight.get(effect) {
            token.cancel();
        }
    }

    /// Partition/shutdown teardown (§9): every in-flight effect settles
    /// through its own task's Shutdown/Cancelled arm.
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// In-flight count (health reporting).
    pub async fn in_flight(&self) -> usize {
        self.state.lock().await.in_flight.len()
    }

    /// Refusal before the effect was admitted to in-flight (duplicate/busy or
    /// a ledger/ring refusal): audit + typed error frame, nothing else.
    async fn refuse(&self, effect: &EffectRef, call: &InboundCall, code: &str, message: &str) {
        self.audit(effect, &call.module, "", code, Some(code), None);
        let _ = self
            .out
            .send(OutboundCallFrame::error(effect, code, message))
            .await;
    }

    async fn replay_recorded(
        &self,
        effect: &EffectRef,
        call: &InboundCall,
        kind: &'static str,
        body: Vec<u8>,
    ) {
        self.audit(effect, &call.module, "", "replayed", Some(kind), None);
        let _ = self
            .out
            .send(OutboundCallFrame {
                effect: effect.clone(),
                kind,
                body,
            })
            .await;
    }

    /// Refusal after the effect entered in-flight: settle it into the current
    /// admission backend so a replay is refused or replayed rather than
    /// re-litigated.
    async fn settle_refused(
        &self,
        effect: &EffectRef,
        call: &InboundCall,
        code: &str,
        message: &str,
    ) {
        let frame = OutboundCallFrame::error(effect, code, message);
        let mut state = self.state.lock().await;
        if state.in_flight.remove(effect).is_some() {
            self.admission
                .settle(&self.peer_fingerprint, effect, frame.kind, &frame.body);
        }
        drop(state);
        self.audit(effect, &call.module, "", code, Some(code), None);
        let _ = self.out.send(frame).await;
    }

    fn audit(
        &self,
        effect: &EffectRef,
        module: &str,
        tool: &str,
        decision: &str,
        outcome: Option<&str>,
        duration_ms: Option<u64>,
    ) {
        let event = AuditEvent {
            ts_unix_ms: now_unix_ms(),
            peer_fingerprint: self.peer_fingerprint.clone(),
            incarnation: effect.incarnation.clone(),
            seq: effect.seq,
            module: module.to_string(),
            tool: tool.to_string(),
            decision: decision.to_string(),
            outcome: outcome.map(str::to_string),
            duration_ms,
        };
        if let Err(e) = self.store.append_audit(&event) {
            // Audit failure must not take down the data plane, but it must
            // scream: it means the tamper-evident record has a gap.
            log::error!("audit append failed: {e}");
        }
    }
}

enum TerminalChoice {
    Dispatched(DispatchOutcome),
    Deadline,
    Cancelled,
    Shutdown,
}

fn append_settled_audit(
    store: &FedStore,
    peer_fingerprint: &str,
    effect: &EffectRef,
    module: &str,
    tool: &str,
    outcome: &str,
    duration_ms: u64,
) {
    let event = AuditEvent {
        ts_unix_ms: now_unix_ms(),
        peer_fingerprint: peer_fingerprint.to_string(),
        incarnation: effect.incarnation.clone(),
        seq: effect.seq,
        module: module.to_string(),
        tool: tool.to_string(),
        decision: "settled".to_string(),
        outcome: Some(outcome.to_string()),
        duration_ms: Some(duration_ms),
    };
    if let Err(e) = store.append_audit(&event) {
        log::error!("audit append failed: {e}");
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The §8.3 canonicalization: strict-parse the body, extract the checked
/// surface name, re-serialize. The returned bytes are what ship to the
/// loopback route — checked object and executed object are the same value by
/// construction.
pub struct CanonicalCall {
    pub name: String,
    pub bytes: Vec<u8>,
}

pub fn canonicalize_call_body(body: &[u8]) -> Result<CanonicalCall, String> {
    let doc = fed_core::strict_json::parse(body).map_err(|e| format!("body: {e}"))?;
    let obj = doc.as_object().expect("strict parse guarantees an object");

    let Some(name) = obj.get("name").and_then(|v| v.as_str()) else {
        return Err("body must carry a string 'name'".to_string());
    };
    if name.is_empty() {
        return Err("body 'name' must be non-empty".to_string());
    }
    match obj.get("arguments") {
        Some(v) if v.is_object() => {}
        Some(_) => return Err("body 'arguments' must be an object".to_string()),
        None => return Err("body must carry an 'arguments' object".to_string()),
    }

    let bytes = serde_json::to_vec(&doc).expect("re-serialization of parsed JSON cannot fail");
    Ok(CanonicalCall {
        name: name.to_string(),
        bytes,
    })
}

fn canonicalize_management_body(body: &[u8]) -> Result<CanonicalCall, String> {
    let doc = fed_core::strict_json::parse(body).map_err(|e| format!("body: {e}"))?;
    let obj = doc.as_object().expect("strict parse guarantees an object");

    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return Err("body must carry a string 'method'".to_string());
    };
    if !valid_operation_name(method) {
        return Err("body 'method' must be a valid operation name".to_string());
    }
    match obj.get("params") {
        Some(v) if v.is_object() => {}
        Some(_) => return Err("body 'params' must be an object".to_string()),
        None => return Err("body must carry a 'params' object".to_string()),
    }

    let bytes = serde_json::to_vec(&doc).expect("re-serialization of parsed JSON cannot fail");
    Ok(CanonicalCall {
        name: method.to_string(),
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store::{StorageBackend, StorageDescriptor};
    use fed_core::profile::Profile;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const INC: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";

    fn effect(seq: u64) -> EffectRef {
        EffectRef {
            incarnation: INC.to_string(),
            seq,
        }
    }

    /// Scripted dispatch: counts calls, optionally delays, returns a fixed
    /// outcome. Cancel calls are counted too.
    struct FakeDispatch {
        calls: AtomicUsize,
        cancels: AtomicUsize,
        observed: StdMutex<Vec<(String, CallSurfaceKind, Vec<u8>)>>,
        delay: Duration,
        outcome: DispatchOutcome,
    }

    impl FakeDispatch {
        fn quick(outcome: DispatchOutcome) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cancels: AtomicUsize::new(0),
                observed: StdMutex::new(Vec::new()),
                delay: Duration::ZERO,
                outcome,
            }
        }

        fn slow(outcome: DispatchOutcome, delay: Duration) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                cancels: AtomicUsize::new(0),
                observed: StdMutex::new(Vec::new()),
                delay,
                outcome,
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
            module: &str,
            surface: CallSurfaceKind,
            body: Vec<u8>,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.observed
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((module.to_string(), surface, body));
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.outcome.clone()
        }

        async fn cancel(&self, _module: &str) {
            self.cancels.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn temp_store(tag: &str) -> (Arc<FedStore>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "fed-fwd-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let desc = StorageDescriptor {
            module_id: "subc-federation".to_string(),
            storage_namespace: "default".to_string(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        };
        (Arc::new(FedStore::open(&desc).unwrap()), dir)
    }

    fn profile_with_expose(entries: &str) -> Profile {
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
              "peers": [
                {{ "name": "p", "public_key_hex": "{peer_hex}",
                   "expose": [ {entries} ],
                   "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
              ]
            }}"#
        );
        Profile::parse(&json, own).unwrap()
    }

    fn test_peer() -> Profile {
        profile_with_expose(r#"{ "module": "stub", "tool": "stub_echo" }"#)
    }

    fn call(seq: u64, module: &str, tool: &str) -> InboundCall {
        InboundCall {
            effect: effect(seq),
            module: module.to_string(),
            surface: CallSurface::Tool,
            mutating: None,
            peer_mgmt_v1: false,
            deadline_ms: 5_000,
            body: format!(r#"{{"name":"{tool}","arguments":{{}}}}"#).into_bytes(),
        }
    }

    fn management_call(seq: u64, module: &str, method: &str) -> InboundCall {
        InboundCall {
            effect: effect(seq),
            module: module.to_string(),
            surface: CallSurface::Management,
            mutating: Some(false),
            peer_mgmt_v1: true,
            deadline_ms: 5_000,
            body: format!(r#"{{"method":"{method}","params":{{}}}}"#).into_bytes(),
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
    async fn exposed_call_dispatches_and_relays_response() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(
            b"result".to_vec(),
        )));
        let (store, dir) = temp_store("allow");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.kind, "response");
        assert_eq!(frame.body, b"result");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);

        // Audit: allowed + settled rows, chain intact.
        assert_eq!(store.audit_len().unwrap(), 2);
        assert_eq!(store.verify_audit_chain().unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unexposed_tool_is_refused_with_zero_dispatch_calls() {
        // The charter's phase-1 refusal acceptance, at the unit boundary:
        // fed_not_exposed AND the dispatch was never touched.
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(vec![])));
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
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unknown_module_is_refused_before_tool_check() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(vec![])));
        let (store, dir) = temp_store("unknown-module");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "aft", "read")).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_unknown_module");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn duplicate_effect_is_refused_in_flight_and_settled() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        // Slow dispatch keeps effect 1 in flight for the first duplicate.
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response(b"ok".to_vec()),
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
            DispatchOutcome::Response(vec![]),
            Duration::from_millis(300),
        ));
        let (store, dir) = temp_store("busy");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 2);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        fwd.on_call(peer, call(2, "stub", "stub_echo")).await;
        fwd.on_call(peer, call(3, "stub", "stub_echo")).await;

        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_busy");

        // The two admitted calls settle normally; only seq 3 was refused.
        let a = rx.recv().await.unwrap();
        let b = rx.recv().await.unwrap();
        assert_eq!(a.kind, "response");
        assert_eq!(b.kind, "response");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn deadline_wins_over_slow_module_and_cancels_loopback() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response(b"too late".to_vec()),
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

    #[tokio::test]
    async fn cancel_aborts_in_flight_dispatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response(vec![]),
            Duration::from_secs(30),
        ));
        let (store, dir) = temp_store("cancel");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        fwd.on_cancel(&effect(1)).await;

        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_cancelled");
        assert_eq!(dispatch.cancels.load(Ordering::SeqCst), 1);

        // Cancel for an unknown/settled effect: no-op, no frame.
        fwd.on_cancel(&effect(99)).await;
        assert!(tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await
            .is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn module_error_relays_verbatim() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        // Byte-exact ErrorBody with local detail the fed layer must not touch
        // because the module, not federation, authored it.
        let module_error =
            br#"{"code":"tool_failed","message":"/private/path/detail is fine here"}"#;
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::ModuleError(
            module_error.to_vec(),
        )));
        let (store, dir) = temp_store("module-error");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.kind, "error");
        assert_eq!(
            frame.body, module_error,
            "module ErrorBody must relay byte-exact"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn pre_dispatch_failure_is_sanitized() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Unavailable(
            "route.bind rejected: config_divergence at /Users/x/subc.jsonc".to_string(),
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
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn bad_call_bodies_are_refused_before_dispatch() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(vec![])));
        let (store, dir) = temp_store("bad-call");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        for (seq, body) in [
            (1u64, br#"{"arguments":{}}"#.to_vec()),         // no name
            (2, br#"{"name":42,"arguments":{}}"#.to_vec()),  // non-string name
            (3, br#"{"name":"x","arguments":[]}"#.to_vec()), // non-object args
            (4, br#"{"name":"x","name":"y","arguments":{}}"#.to_vec()), // duplicate key
            (5, b"not json".to_vec()),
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

    #[tokio::test]
    async fn unknown_surface_is_refused_and_the_next_call_still_dispatches() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(
            b"ok".to_vec(),
        )));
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
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(vec![])));
        let (store, dir) = temp_store("mgmt-gate");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut inbound = management_call(1, "quota", "usage.get");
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
        )));
        let (store, dir) = temp_store("mgmt-allow");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        let mut inbound = management_call(1, "quota", "usage.get");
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

    #[tokio::test]
    async fn unexposed_management_operation_is_refused_with_zero_dispatch_calls() {
        let profile = profile_with_expose(r#"{ "module": "quota", "operation": "usage.get" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(vec![])));
        let (store, dir) = temp_store("mgmt-refuse");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, management_call(1, "quota", "usage.set"))
            .await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn cross_axis_confusion_refuses_management_calls_with_tool_exposure_only() {
        let profile = profile_with_expose(r#"{ "module": "m", "tool": "x" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(vec![])));
        let (store, dir) = temp_store("axis-mgmt");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, management_call(1, "m", "x")).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn cross_axis_confusion_refuses_tool_calls_with_operation_exposure_only() {
        let profile = profile_with_expose(r#"{ "module": "m", "operation": "x" }"#);
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response(vec![])));
        let (store, dir) = temp_store("axis-tool");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "m", "x")).await;
        assert_eq!(error_code(&rx.recv().await.unwrap()), "fed_not_exposed");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn shutdown_settles_in_flight_with_fed_shutdown() {
        let profile = test_peer();
        let peer = &profile.peers[0];
        let dispatch = Arc::new(FakeDispatch::slow(
            DispatchOutcome::Response(vec![]),
            Duration::from_secs(30),
        ));
        let (store, dir) = temp_store("shutdown");
        let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

        fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        fwd.shutdown();

        let frame = rx.recv().await.unwrap();
        assert_eq!(error_code(&frame), "fed_shutdown");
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
}
