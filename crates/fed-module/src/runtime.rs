//! The peer runtime: composes fed-core's layers with the subc side.
//!
//! Epoch pushes use a two-hop courier chain: the worker verifies the CKCRED
//! compact JWS against the live account JWKS before fan-out, then the daemon
//! verifies the rendezvous envelope and parses the opaque inner JWS without
//! re-verifying it. The worker is therefore the account-signature attestor and
//! the rendezvous envelope is the fed-cloud courier attestation.
//!
//! Per profile peer, one [`PeerRuntime`] owns the connection lifecycle:
//! dial-with-backoff or accept using the configured initiator rules, Noise
//! handshake, hello negotiation, then one composition loop per established
//! session that:
//! - sends exposed-catalog snapshots (initial + on local catalog change),
//! - translates inbound snapshots and reconciles re-export providers
//!   (`fed:<fp>:<module>`, one loopback connection each),
//! - routes inbound `call`/`call_cancel` to the per-peer [`Forwarder`],
//! - forwards local consumers' calls (arriving via re-export providers) as
//!   outbound `call` frames and settles them on `call_frame`s,
//! - tears everything down deterministically on session loss.
//!
//! The listener (one per process, when `listen_addr` is set) lives here too:
//! it accepts, handshakes against all pinned peer keys, and hands the
//! session to the owning peer's runtime.
//!
//! The listener (one per process, when `listen_addr` is set) lives here too:
//! it accepts, handshakes against ALL pinned peer keys, and hands the
//! session to the owning peer's runtime.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, Weak,
    },
    time::{Duration, Instant},
};

#[cfg(test)]
use std::sync::atomic::AtomicBool;

use cortexkit_store::StoreError;
use fed_core::{
    catalog::{
        build_snapshot_with_exposure, translate_snapshot, RemoteModule, WireExecutionMode,
        WireOpKind,
    },
    frame::{
        encode_frame, CallFrameKind, CallSurface, EffectRef, EffectStatusKind, FedFrame, FedHeader,
    },
    identity::{DeviceKeypair, PublicKey},
    profile::{
        parse_a2_member_exposure_claims, BindIdentityConfig, ExposeEntry, ExposureClaimPresence,
        MemberExposureClaims, Peer, Profile, DEFAULT_DEADLINE_MS, DEFAULT_KEEPALIVE_MS,
        DEFAULT_LEDGER_RETENTION_GRACE_MS, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT,
        DEFAULT_MAX_LEDGER_BYTES_PER_PEER, DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
        DEFAULT_RECONNECT_GRACE_MS,
    },
    rdv::{
        choose_session_winner, lower_pubkey_initiates, Candidate, CandidateKind,
        CandidateProvenance, DecimalString, DialPlan, EpochPushClaims, EpochPushReason,
        LocalTombstoneRecord, RegistryRow, SessionCandidate, SessionWinner,
    },
    session::{
        call_cancel_header, call_frame_header, call_header, catalog_header,
        effect_status_result_header, exchange_hello, CloseReason, HelloParams, NegotiatedSession,
        OutboundFrame, SessionClosed, SessionDriver, SessionEvent, SessionHandle,
        SUPPORTED_FEATURES,
    },
    transport::{initiate, respond, NoiseSession, HANDSHAKE_TIMEOUT},
};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use subc_client_rs::{serve_with_handle, ModuleHandle};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch, Mutex, Notify, Semaphore},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

pub(crate) use crate::store::ExposureProvenance;
use crate::store::{RosterCasCommit, RosterRetryCommit};

use crate::{
    admission::{
        verify_org_transport_binding, OrgBindingRefusal, OrgTransportAdmission,
        OrgTransportBindingInputs, OrgTransportGate,
    },
    forwarder::{
        CallSurfaceKind, EffectAdmission, ExecutionBudget, Forwarder, InboundCall,
        OutboundCallFrame, PureDedupTracker, RingAdmission,
    },
    ledger::{LedgerAdmission, LedgerQuotaObserver, LedgerReachability, LedgerRetention},
    rdv_relay::{connect_relay_noise, RelayControlHandle, RelayGrantTicket, RelayNoiseRole},
    recovery::{
        pending_status_queries, reconcile_peer, PendingStatusQueries, ReconcileResult,
        RecoveryContext, RecoveryPermit, RecoverySettlement, StatusQueryAnswer,
    },
    reexport::{
        reexport_manifest, reexportable, translated_manifest_bytes, validate_class_a,
        CatalogCapViolation, CLASS_B_MANIFEST_BYTES_PER_PEER, CLASS_B_TOTAL_MODULES,
    },
    roster::{
        org_session_admission_fresh, LocalMembershipAuthority, LocalTrust, OrgMembership,
        Provenance, RosterAuthority, RosterEntry,
    },
    store::{
        CappedLedgerAnswer, CappedLedgerBody, DurableExposureRecord, FedStore,
        RdvReenrollmentResetRequirement, RdvSupersessionDisposition, RdvSupersessionReconciliation,
        SettlementTransition,
    },
    subc::{CatalogClient, CatalogClientError, ConsumerDispatchShared, LocalCatalog, PeerDispatch},
};

trait SessionStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> SessionStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

type BoxedSessionStream = Box<dyn SessionStream>;

#[cfg(any(test, feature = "fault-hooks"))]
use crate::store::FaultPoint;
#[cfg(test)]
use crate::store::LedgerAnswer;

/// Dial backoff (fed-wire §2.1): 1 s initial, 60 s cap, ±20 % jitter.
const DIAL_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const DIAL_BACKOFF_CAP: Duration = Duration::from_secs(60);
const RELAY_GRANT_BUDGET: Duration = Duration::from_secs(5);
/// A provider generation gets five seconds to finish requests accepted before a
/// catalog reclassification freezes it. Expiry requests cooperative force-cancel;
/// activation still waits for observable quiescence rather than treating the
/// cancellation request as an acknowledgement.
const PROVIDER_DRAIN_DEADLINE: Duration = Duration::from_secs(5);
const PROVIDER_FORCE_CANCEL_SETTLE_BUDGET: Duration = Duration::from_secs(1);
const TOMBSTONE_RETRY_INITIAL: Duration = Duration::from_secs(1);
const TOMBSTONE_RETRY_CAP: Duration = Duration::from_secs(60);
const EXPOSURE_RECOVERY_RETRY_INITIAL: Duration = Duration::from_secs(1);
const EXPOSURE_RECOVERY_RETRY_CAP: Duration = Duration::from_secs(60);
const EXPOSURE_RECOVERY_IDLE_POLL: Duration = Duration::from_secs(30);
const INCOMPATIBLE_DAEMON_BYE: &str = "incompatible_daemon";
const FED_SUSPENDED_BYE: &str = fed_core::rdv::FED_SUSPENDED_TERMINAL;

/// Audit retention: a background worker prunes old audit rows in bounded
/// batches, so a large backlog never monopolizes the SQLite connection.
const AUDIT_PRUNE_BATCH_ROWS: u64 = 512;
/// A 30-second poll is the correctness backstop if an append-to-worker signal
/// is lost or the process restarts with an existing backlog.
const AUDIT_PRUNE_POLL_MS: u64 = 30_000;
/// Eight batches bound one wake to 4096 deleted rows before the worker yields.
const AUDIT_MAX_BATCHES_PER_WAKE: usize = 8;
const _: () = assert!(AUDIT_PRUNE_BATCH_ROWS > 0);
const _: () = assert!(AUDIT_MAX_BATCHES_PER_WAKE > 0);

const EFFECT_STATUS_CONCURRENT_LIMIT: usize = 16;
const EFFECT_STATUS_RATE_PER_SECOND: f64 = 32.0;
const EFFECT_STATUS_RATE_BURST: f64 = 32.0;
const STARTUP_BUFFER_OVERFLOW_BYE: &str = "fed_startup_buffer_overflow";

// Startup recovery must keep reading the ordered transport so effect-status
// results cannot be trapped behind ordinary frames. These explicit memory-policy
// limits allow a legitimate short recovery burst while preventing one peer from
// retaining an OOM-sized queue before admission can apply its execution limit.
const STARTUP_BUFFER_EVENT_LIMIT: usize = 1_024;
const STARTUP_BUFFER_SESSION_BYTE_LIMIT: u64 = 256 * 1024 * 1024;
const STARTUP_BUFFER_PROCESS_BYTE_LIMIT: u64 = 1024 * 1024 * 1024;

/// Process-wide ceiling on catalog snapshots being DOM-parsed at once, across
/// ALL peers. The per-peer `catalog_processing` lock already serializes one
/// peer's parses; this bounds the cross-peer sum so peak catalog-parse memory
/// is `CATALOG_PARSE_CONCURRENCY × MAX_CATALOG_BODY_BYTES` (~8 MiB) regardless
/// of how many peers refresh simultaneously — catalog parsing is DOM-first, so
/// this permit is the only allocation bound between the frame-size cap and the
/// translated manifest. Kept as a per-daemon Semaphore, never a process-global
/// static: shared mutable process state breaks test isolation under parallel
/// test runs (a lesson this codebase already paid for once).
const CATALOG_PARSE_CONCURRENCY: usize = 8;

/// Build the per-daemon catalog-parse concurrency limiter shared across peers.
pub fn new_catalog_parse_permits() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(CATALOG_PARSE_CONCURRENCY))
}

pub fn new_startup_buffer_budget() -> Arc<StartupBufferBudget> {
    Arc::new(StartupBufferBudget::new(STARTUP_BUFFER_PROCESS_BYTE_LIMIT))
}

const CATALOG_SEED_ATTEMPTS: usize = 3;
const CATALOG_SEED_RETRY_DELAY: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompatibleTerminal {
    pub message: String,
}

pub type CatalogWatchValue = Option<Result<Arc<LocalCatalog>, IncompatibleTerminal>>;

/// Create the retained process-wide catalog stream. `None` is preserved until
/// startup obtains a real daemon catalog; an empty synthetic snapshot is unsafe
/// because peers would interpret it as a re-export withdrawal.
pub fn new_catalog_watch() -> watch::Sender<CatalogWatchValue> {
    watch::channel(None).0
}

/// Everything shared by all peers of one fed-module process.
pub struct Shared {
    pub keypair: Arc<DeviceKeypair>,
    pub profile: Profile,
    pub store: Arc<FedStore>,
    /// Live roster projection shared by every peer runtime and control path.
    pub roster: Arc<RosterAuthority>,
    /// Shared local account/org membership authority consumed by every peer.
    pub local_membership: Arc<LocalMembershipAuthority>,
    pub catalog: CatalogClient,
    /// Retained catalog sender. It lives here so dropping the poller cannot make
    /// receiver closure look like an incompatible daemon.
    pub catalog_tx: watch::Sender<CatalogWatchValue>,
    /// Established sessions only, keyed by the pinned peer fingerprint.
    pub active_peers: StdMutex<HashMap<String, u64>>,
    /// Wakes the hub whenever the active-set cadence may have changed.
    pub catalog_hub_wake: Notify,
    pub dispatch: Arc<ConsumerDispatchShared>,
    pub relay_control: Option<RelayControlHandle>,
    pub connection_file: PathBuf,
    /// The fed-module's own module id + launch nonce (consumer identity for
    /// re-export provider connections' HELLOs under the P2 reservation).
    pub own_module_id: String,
    pub health: Arc<HealthState>,
    pub shutdown: CancellationToken,
    /// Process-wide catalog-parse concurrency limiter (bounds peak parse memory
    /// across all peers; see CATALOG_PARSE_CONCURRENCY).
    pub catalog_parse_permits: Arc<Semaphore>,
    /// Aggregate retained frame-body budget for every session waiting on startup
    /// recovery. Per-session limits alone do not bound simultaneous reconnects.
    pub startup_buffer_budget: Arc<StartupBufferBudget>,
}

impl Shared {
    fn catalog_poll_interval(&self) -> Duration {
        let keepalive_ms = self
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .copied()
            .min()
            .unwrap_or(DEFAULT_KEEPALIVE_MS);
        Duration::from_millis(keepalive_ms)
    }

    fn register_active_peer(&self, peer: &Peer) {
        let fingerprint = peer.public_key.fingerprint();
        let previous = self
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(fingerprint.clone(), peer.keepalive_interval_ms);
        debug_assert!(previous.is_none(), "peer {fingerprint} was already active");
        self.catalog_hub_wake.notify_one();
    }

    fn unregister_active_peer(&self, peer: &Peer) {
        let fingerprint = peer.public_key.fingerprint();
        let removed = self
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&fingerprint);
        debug_assert!(removed.is_some(), "peer {fingerprint} was not active");
        if removed.is_some() {
            self.catalog_hub_wake.notify_one();
        }
    }
}

fn publish_catalog_if_changed(shared: &Shared, local: LocalCatalog) {
    let changed = !matches!(
        &*shared.catalog_tx.borrow(),
        Some(Ok(current)) if current.generation == local.generation
    );
    if changed {
        shared.catalog_tx.send_replace(Some(Ok(Arc::new(local))));
    }
}

fn record_successful_catalog_poll(shared: &Shared) {
    shared.health.set_last_successful_poll_ms(unix_now_ms());
}

/// Obtain a real initial catalog before any peer runtime can become established.
pub async fn seed_catalog_hub(shared: &Shared) -> Result<(), String> {
    for attempt in 1..=CATALOG_SEED_ATTEMPTS {
        match shared.catalog.list().await {
            Ok(local) => {
                record_successful_catalog_poll(shared);
                publish_catalog_if_changed(shared, local);
                return Ok(());
            }
            Err(CatalogClientError::IncompatibleDaemon(message)) => {
                return Err(format!(
                    "catalog daemon is incompatible; refusing startup: {message}"
                ));
            }
            Err(error) if attempt < CATALOG_SEED_ATTEMPTS => {
                log::warn!(
                    "startup catalog.list attempt {attempt}/{CATALOG_SEED_ATTEMPTS} failed: {error}"
                );
                sleep(CATALOG_SEED_RETRY_DELAY).await;
            }
            Err(error) => {
                return Err(format!(
                    "startup catalog.list failed after {CATALOG_SEED_ATTEMPTS} attempts: {error}"
                ));
            }
        }
    }
    unreachable!("the bounded startup catalog loop always returns")
}

struct BeforeIncompatibleCancel {
    published: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

async fn run_catalog_hub(shared: Arc<Shared>) {
    run_catalog_hub_loop(shared, None).await;
}

async fn run_catalog_hub_loop(
    shared: Arc<Shared>,
    mut before_incompatible_cancel: Option<BeforeIncompatibleCancel>,
) {
    let cadence = shared.catalog_poll_interval();
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + cadence, cadence);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            () = shared.shutdown.cancelled() => return,
            () = shared.catalog_hub_wake.notified() => {
                let cadence = shared.catalog_poll_interval();
                tick = tokio::time::interval_at(tokio::time::Instant::now() + cadence, cadence);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            }
            _ = tick.tick() => {
                match shared.catalog.list().await {
                    Ok(local) => {
                        record_successful_catalog_poll(&shared);
                        publish_catalog_if_changed(&shared, local);
                    }
                    Err(CatalogClientError::IncompatibleDaemon(message)) => {
                        log::error!("catalog daemon wire-version incompatibility; refusing to retry: {message}");
                        shared.catalog_tx.send_replace(Some(Err(IncompatibleTerminal { message })));
                        if let Some(hook) = before_incompatible_cancel.take() {
                            let _ = hook.published.send(());
                            let _ = hook.release.await;
                        }
                        shared.shutdown.cancel();
                        return;
                    }
                    Err(error) => {
                        log::warn!("catalog.list failed: {error}");
                    }
                }
            }
        }
    }
}

/// Spawn the single catalog poller and a supervisor that makes a poller panic
/// process-fatal instead of silently freezing catalog updates for every peer.
pub fn spawn_catalog_hub(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    let hub = tokio::spawn(run_catalog_hub(shared));
    tokio::spawn(async move {
        match hub.await {
            Ok(()) => {}
            Err(error) if error.is_panic() => {
                log::error!("process-wide catalog hub panicked: {error}");
                // Deployment is assumed to have an external daemon supervisor
                // that restarts aborted modules; without one, a loud stop is still
                // safer and more diagnosable than a silently frozen catalog.
                std::process::abort();
            }
            Err(error) => {
                log::error!("process-wide catalog hub stopped unexpectedly: {error}");
            }
        }
    })
}

#[derive(Debug, Clone, Copy)]
struct AuditRetentionStatus {
    count: u64,
    age_prefix_remains: bool,
}

fn audit_low_water(max_rows: u64) -> u64 {
    max_rows.saturating_mul(3) / 4
}

fn audit_cutoff_unix_ms(retention_ms: u64) -> i64 {
    unix_now_ms()
        .saturating_sub(retention_ms)
        .min(i64::MAX as u64) as i64
}

async fn read_audit_retention_status(
    store: &Arc<FedStore>,
    cutoff_unix_ms: i64,
) -> Result<AuditRetentionStatus, String> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || {
        let count = store.audit_len().map_err(|error| error.to_string())?;
        let age_prefix_remains = store
            .fed_audit_age_prefix_remains(cutoff_unix_ms)
            .map_err(|error| error.to_string())?;
        Ok(AuditRetentionStatus {
            count,
            age_prefix_remains,
        })
    })
    .await
    .map_err(|error| format!("audit retention status task failed: {error}"))?
}

async fn run_audit_retention_wake(
    store: &Arc<FedStore>,
    retention_ms: u64,
    max_rows: u64,
    shutdown: &CancellationToken,
    max_batches_per_wake: usize,
) -> bool {
    assert!(max_batches_per_wake > 0);

    let low_water = audit_low_water(max_rows);
    let cutoff_unix_ms = audit_cutoff_unix_ms(retention_ms);
    let status = match read_audit_retention_status(store, cutoff_unix_ms).await {
        Ok(status) => status,
        Err(error) => {
            log::error!("audit retention status read failed: {error}");
            return false;
        }
    };
    if status.count <= max_rows && !status.age_prefix_remains {
        return false;
    }

    let mut hit_batch_ceiling = true;
    for _ in 0..max_batches_per_wake {
        if shutdown.is_cancelled() {
            return false;
        }
        let batch_store = Arc::clone(store);
        let outcome = tokio::task::spawn_blocking(move || {
            batch_store.fed_audit_prune_batch(
                cutoff_unix_ms,
                max_rows,
                low_water,
                AUDIT_PRUNE_BATCH_ROWS,
            )
        })
        .await;
        let outcome = match outcome {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => {
                log::error!("audit retention prune batch failed: {error}");
                return false;
            }
            Err(error) => {
                log::error!("audit retention prune batch task failed: {error}");
                return false;
            }
        };
        if outcome.deleted_rows == 0 || outcome.target_exhausted {
            hit_batch_ceiling = false;
            break;
        }
        // Let appends and other store users run between bounded transactions.
        tokio::task::yield_now().await;
    }

    if !hit_batch_ceiling || shutdown.is_cancelled() {
        return false;
    }

    // A wake that consumed its full batch budget re-arms only while there is
    // actual work left. This keeps a large backlog moving without turning an
    // already-drained table into a spin loop.
    match read_audit_retention_status(store, cutoff_unix_ms).await {
        Ok(status) => status.count > low_water || status.age_prefix_remains,
        Err(error) => {
            log::error!("audit retention self-reschedule check failed: {error}");
            false
        }
    }
}

/// Run the single process-global audit retention worker. It is deliberately
/// parameterized for tests so the real loop can use short poll intervals and a
/// small wake ceiling without changing production policy.
async fn run_audit_retention_task(
    store: Arc<FedStore>,
    retention_ms: u64,
    max_rows: u64,
    shutdown: CancellationToken,
    wake: Arc<Notify>,
    poll_interval: Duration,
    max_batches_per_wake: usize,
) {
    assert!(max_batches_per_wake > 0);

    loop {
        let notified = wake.notified();
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = sleep(poll_interval) => {},
            () = notified => {},
        }

        if run_audit_retention_wake(
            &store,
            retention_ms,
            max_rows,
            &shutdown,
            max_batches_per_wake,
        )
        .await
        {
            // Notify coalescing makes this a near-term self-reschedule without
            // allocating another timer for every bounded batch.
            wake.notify_one();
            tokio::task::yield_now().await;
        }
    }
}

/// Spawn the one process-global audit retention worker and register its
/// best-effort append wake with the shared store.
pub fn spawn_audit_retention_task(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    let wake = Arc::new(Notify::new());
    let append_wake = Arc::clone(&wake);
    shared
        .store
        .register_audit_prune_wake(move || append_wake.notify_one());
    tokio::spawn(run_audit_retention_task(
        Arc::clone(&shared.store),
        shared.profile.audit_retention_ms,
        shared.profile.audit_max_rows,
        shared.shutdown.clone(),
        wake,
        Duration::from_millis(AUDIT_PRUNE_POLL_MS),
        AUDIT_MAX_BATCHES_PER_WAKE,
    ))
}

/// Per-peer tunnel state for the health.check domain report (charter:
/// health from day one — per-peer tunnel state, keepalive freshness proxy).
pub struct HealthState {
    peers: std::sync::Mutex<HashMap<String, PeerHealthEntry>>,
    rendezvous: std::sync::Mutex<RendezvousHealth>,
    catalog_modules: std::sync::Mutex<HashMap<String, usize>>,
    last_successful_poll_ms: AtomicU64,
    unverified_offers_dropped: AtomicU64,
}

impl Default for HealthState {
    fn default() -> Self {
        Self {
            peers: std::sync::Mutex::new(HashMap::new()),
            rendezvous: std::sync::Mutex::new(RendezvousHealth::Disabled),
            catalog_modules: std::sync::Mutex::new(HashMap::new()),
            last_successful_poll_ms: AtomicU64::new(0),
            unverified_offers_dropped: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RendezvousHealth {
    Connected,
    Unreachable,
    Disabled,
    #[serde(rename = "account_key_mismatch")]
    AccountKeyMismatch,
}

#[derive(Clone, serde::Serialize)]
pub struct LedgerCapacityHealth {
    pub quota_bytes: u64,
    pub reservation_bytes: u64,
    pub capacity_ratio: f64,
    pub guaranteed_concurrent_admissions: u64,
    pub local_execution_target: u64,
    pub reservation_full_observed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Clone, serde::Serialize)]
pub struct PeerHealthEntry {
    /// `dialing` | `awaiting_dial` | `established` | `dormant` | `closed:<reason>`
    pub tunnel: String,
    /// `direct` for TCP sessions, `relay` for relay WebSocket sessions. Omitted while no session is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carrier: Option<&'static str>,
    /// Unix ms of the last state transition.
    pub since_unix_ms: u64,
    /// Unix ms of the dormant reconnect deadline, present only while dormant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline_unix_ms: Option<u64>,
    pub gate_closed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate_closed_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poisoned_ledger_epoch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_refusal_reason: Option<String>,
    /// Informational reservation capacity; warnings never close the serving gate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger_capacity: Option<LedgerCapacityHealth>,
}

impl HealthState {
    pub fn set(&self, peer_name: &str, tunnel: impl Into<String>) {
        self.set_with_deadline(peer_name, tunnel, None, None);
    }

    fn set_established(&self, peer_name: &str, carrier: CarrierKind) {
        self.set_with_deadline(peer_name, "established", None, Some(carrier.health_label()));
    }

    pub fn set_dormant(&self, peer_name: &str, deadline: Instant) {
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        let now_ms = unix_now_ms();
        self.set_with_deadline(
            peer_name,
            "dormant",
            Some(now_ms.saturating_add(remaining_ms)),
            None,
        );
    }

    fn set_with_deadline(
        &self,
        peer_name: &str,
        tunnel: impl Into<String>,
        deadline_unix_ms: Option<u64>,
        carrier: Option<&'static str>,
    ) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let tunnel = tunnel.into();
        let poisoned_ledger_epoch = peers
            .get(peer_name)
            .and_then(|entry| entry.poisoned_ledger_epoch.clone());
        let catalog_refusal_reason = peers
            .get(peer_name)
            .and_then(|entry| entry.catalog_refusal_reason.clone());
        let ledger_capacity = peers
            .get(peer_name)
            .and_then(|entry| entry.ledger_capacity.clone());
        let gate_closed = tunnel != "established";
        peers.insert(
            peer_name.to_string(),
            PeerHealthEntry {
                gate_closed_reason: gate_closed.then(|| tunnel.clone()),
                gate_closed,
                poisoned_ledger_epoch,
                catalog_refusal_reason,
                ledger_capacity,
                tunnel,
                carrier,
                since_unix_ms: unix_now_ms(),
                deadline_unix_ms,
            },
        );
    }

    fn set_gate_closed(&self, peer_name: &str, reason: &str) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(peer_name) {
            entry.gate_closed = true;
            entry.gate_closed_reason = Some(reason.to_string());
        }
    }

    fn set_gate_open(&self, peer_name: &str) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(peer_name) {
            entry.gate_closed = false;
            entry.gate_closed_reason = None;
        }
    }

    fn set_poisoned_epoch(&self, peer_name: &str, epoch: Option<String>) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(peer_name) {
            entry.poisoned_ledger_epoch = epoch;
            if entry.poisoned_ledger_epoch.is_some() {
                entry.gate_closed = true;
                entry.gate_closed_reason = Some("peer ledger epoch is poisoned".to_string());
            }
        }
    }

    fn set_catalog_refusal(&self, peer_name: &str, reason: Option<String>) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(peer_name) {
            entry.catalog_refusal_reason = reason;
        }
    }

    fn set_ledger_capacity(
        &self,
        peer_name: &str,
        quota_bytes: u64,
        reservation_bytes: u64,
        local_execution_target: u64,
    ) {
        let guaranteed = quota_bytes.checked_div(reservation_bytes).unwrap_or(0);
        let ratio = if reservation_bytes == 0 {
            0.0
        } else {
            quota_bytes as f64 / reservation_bytes as f64
        };
        let mut warnings = Vec::new();
        if reservation_bytes > quota_bytes {
            warnings.push("peer_body_cap_exceeds_ledger_byte_quota".to_string());
            log::warn!(
                "peer {peer_name} body cap {reservation_bytes} exceeds ledger byte quota {quota_bytes}"
            );
        }
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(peer_name) {
            entry.ledger_capacity = Some(LedgerCapacityHealth {
                quota_bytes,
                reservation_bytes,
                capacity_ratio: ratio,
                guaranteed_concurrent_admissions: guaranteed,
                local_execution_target,
                reservation_full_observed: false,
                warnings,
            });
        }
    }

    fn observe_reservation_driven_ledger_full(&self, peer_name: &str) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let Some(capacity) = peers
            .get_mut(peer_name)
            .and_then(|entry| entry.ledger_capacity.as_mut())
        else {
            return;
        };
        capacity.reservation_full_observed = true;
        if capacity.guaranteed_concurrent_admissions < capacity.local_execution_target
            && !capacity
                .warnings
                .iter()
                .any(|warning| warning == "observed_reservation_pressure_below_execution_target")
        {
            capacity
                .warnings
                .push("observed_reservation_pressure_below_execution_target".to_string());
            log::warn!(
                "peer {peer_name} observed reservation-driven fed_ledger_full with capacity {} below local execution target {}",
                capacity.guaranteed_concurrent_admissions,
                capacity.local_execution_target
            );
        }
    }

    fn ledger_quota_observer(self: &Arc<Self>, peer_name: &str) -> Arc<dyn LedgerQuotaObserver> {
        Arc::new(HealthLedgerQuotaObserver {
            health: Arc::clone(self),
            peer_name: peer_name.to_string(),
        })
    }

    fn reserve_catalog_modules(
        self: &Arc<Self>,
        peer_fp: &str,
        candidate_modules: usize,
    ) -> Result<CatalogReservation, CatalogCapViolation> {
        let mut modules = self
            .catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let previous = modules.get(peer_fp).copied();
        let current_total: usize = modules.values().copied().sum();
        let observed = current_total
            .saturating_sub(previous.unwrap_or(0))
            .saturating_add(candidate_modules);
        if observed > CLASS_B_TOTAL_MODULES {
            return Err(CatalogCapViolation {
                dimension: "total_modules",
                observed,
                limit: CLASS_B_TOTAL_MODULES,
            });
        }
        modules.insert(peer_fp.to_string(), candidate_modules);
        Ok(CatalogReservation {
            health: Arc::clone(self),
            peer_fp: peer_fp.to_string(),
            previous,
            committed: false,
        })
    }

    fn release_catalog_modules(&self, peer_fp: &str) {
        self.catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(peer_fp);
    }

    #[cfg(test)]
    fn catalog_module_total(&self) -> usize {
        self.catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .copied()
            .sum()
    }

    pub fn set_rendezvous(&self, status: RendezvousHealth) {
        *self.rendezvous.lock().unwrap_or_else(|p| p.into_inner()) = status;
    }

    fn set_last_successful_poll_ms(&self, timestamp_ms: u64) {
        self.last_successful_poll_ms
            .store(timestamp_ms, Ordering::Relaxed);
    }

    pub(crate) fn observe_unverified_offer_drop(&self) {
        self.unverified_offers_dropped
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot for the health.check metrics payload.
    pub fn snapshot(&self) -> serde_json::Value {
        let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let rendezvous = *self.rendezvous.lock().unwrap_or_else(|p| p.into_inner());
        let last_successful_poll_ms = self.last_successful_poll_ms.load(Ordering::Relaxed);
        let unverified_offers_dropped = self.unverified_offers_dropped.load(Ordering::Relaxed);
        serde_json::json!({
            "peers": peers.clone(),
            "rendezvous": rendezvous,
            "last_successful_poll_ms": last_successful_poll_ms,
            "unverified_offers_dropped": unverified_offers_dropped,
        })
    }

    /// Overall status derived from per-peer tunnel state, classified three ways:
    /// AVAILABLE (`established` | `dormant`), NEUTRAL (`awaiting_dial`), and DOWN
    /// (everything else: `dialing`, `closed:<reason>`).
    ///
    /// - Failing (first bool): every configured peer is non-available AND at
    ///   least one is genuinely DOWN. Peers parked in `awaiting_dial` are
    ///   NEUTRAL, not down: an accept-only peer (e.g. a phone that dials in)
    ///   sits in `awaiting_dial` forever by design while it waits for the remote
    ///   to dial. Reporting Failing for that idle listener would be a lie —
    ///   nothing has failed — and a Failing self-report is one policy step from
    ///   a supervisor reap that would drop the listener mid-connect. Genuine
    ///   dial failures surface as `dialing` transitions and `closed:<reason>`,
    ///   which DO count as down, so neutrality here does not mask an unreachable
    ///   dial-capable peer.
    /// - Degraded (second bool): any DOWN peer, or any `dormant` peer (dormant
    ///   is deliberately first-class degraded). `awaiting_dial` peers do not
    ///   count toward degraded: an idle listener with no failed or dormant
    ///   tunnels reports Ok, with the per-peer tunnel detail still visible in
    ///   the metrics snapshot emitted by `snapshot()`.
    pub fn status(&self) -> (bool, bool) {
        let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let total = peers.len();
        let available = peers
            .values()
            .filter(|p| p.tunnel == "established" || p.tunnel == "dormant")
            .count();
        let down = peers
            .values()
            .filter(|p| {
                p.tunnel != "established" && p.tunnel != "dormant" && p.tunnel != "awaiting_dial"
            })
            .count();
        let dormant = peers.values().any(|p| p.tunnel == "dormant");
        let all_down = total > 0 && available == 0 && down > 0;
        let degraded = down > 0 || dormant;
        (all_down, degraded)
    }
}

struct HealthLedgerQuotaObserver {
    health: Arc<HealthState>,
    peer_name: String,
}

impl LedgerQuotaObserver for HealthLedgerQuotaObserver {
    fn observe_reservation_driven_full(&self) {
        self.health
            .observe_reservation_driven_ledger_full(&self.peer_name);
    }
}

struct CatalogReservation {
    health: Arc<HealthState>,
    peer_fp: String,
    previous: Option<usize>,
    committed: bool,
}

impl CatalogReservation {
    fn commit(mut self, actual_modules: usize) {
        let mut modules = self
            .health
            .catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if actual_modules == 0 {
            modules.remove(&self.peer_fp);
        } else {
            modules.insert(self.peer_fp.clone(), actual_modules);
        }
        self.committed = true;
    }
}

impl Drop for CatalogReservation {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut modules = self
            .health
            .catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(previous) = self.previous {
            modules.insert(self.peer_fp.clone(), previous);
        } else {
            modules.remove(&self.peer_fp);
        }
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Per-peer state machine handle.
pub struct PeerRuntime {
    shared: Arc<Shared>,
    peer: Arc<Peer>,
    origin: PeerOrigin,
    admission: Arc<PeerAdmission>,
    /// One mutating network-admission lane per peer. The current runtime has at
    /// most one live session per peer, so this single lane is the cross-session
    /// drain rule in fed-wire §8.8; future overlap/rekey support can batch here
    /// as long as it preserves seq order.
    mutating_lane: Arc<Mutex<()>>,
    /// Sessions hand inbound accepted streams to the owning peer runtime.
    accepted_rx: mpsc::Receiver<(BoxedSessionStream, NoiseSession)>,
    /// Account-scoped rendezvous control messages wake the peer loop without
    /// going through the data-plane SessionDriver or its staleness timers.
    control_rx: mpsc::Receiver<PeerControl>,
}

#[derive(Clone)]
pub struct PeerControlHandle {
    tx: mpsc::Sender<PeerControl>,
}

impl PeerControlHandle {
    async fn send(&self, command: PeerControl) {
        let _ = self.tx.send(command).await;
    }

    fn try_send(&self, command: PeerControl) {
        let _ = self.tx.try_send(command);
    }
}

#[derive(Debug)]
enum PeerControl {
    LiveCandidates(Vec<Candidate>),
    /// Newly discovered candidates were persisted to the store for an already
    /// registered peer (a static profile peer, or one discovered earlier).
    /// Carries no payload: the ConnectionManager re-reads persisted candidates
    /// from the store on its next loop turn; this only wakes a parked dial loop
    /// that would otherwise sit in `awaiting_dial` until a keepalive or offer.
    CandidatesRefreshed,
    /// An authoritative registry snapshot withdrew rendezvous state for this
    /// peer. Static profile configuration remains, but live sessions must close.
    SnapshotWithdrawn,
    RosterChanged(RosterEntry),
    LocalMembershipChanged {
        hard_fence: bool,
    },
    RelayGrant(Box<RelayGrantTicket>),
    Tombstone,
    TombstoneCleared,
}

/// Result of handling a couriered epoch push. Equal redelivery is an
/// acknowledged no-op; lower epochs and malformed/unknown actions are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochPushDisposition {
    Applied,
    Idempotent,
    Refused,
}

#[derive(Clone)]
pub struct RendezvousRuntime {
    shared: Arc<Shared>,
    router: AcceptRouter,
    peers: Arc<StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>>,
    #[cfg(test)]
    before_peer_insert: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    before_candidate_refresh: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    after_roster_downgrade: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    before_grace_cas: Arc<StdMutex<Option<TestStageWait>>>,
    #[cfg(test)]
    live_candidate_applications: Arc<AtomicU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerOrigin {
    StaticProfile,
    RendezvousDiscovered,
}

struct RendezvousPeerEntry {
    admission: Arc<PeerAdmission>,
    control: PeerControlHandle,
    origin: PeerOrigin,
}

/// Route an accepted connection to its peer runtime by authenticated key.
#[derive(Clone)]
pub struct AcceptRouter {
    inner: Arc<AcceptRouterInner>,
}

#[derive(Debug, Default)]
struct TransientTombstoneState {
    legacy: bool,
    generations: BTreeMap<u64, BTreeSet<String>>,
}

#[derive(Clone)]
struct RosterRetryRequest {
    desired: RosterEntry,
    expected_predecessor: Option<RosterEntry>,
    freshness_generation: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
struct GraceRetryRequest {
    suspended: RosterEntry,
    expected_predecessor: RosterEntry,
}

struct GraceRetryState {
    active: GraceRetryRequest,
    queued: Option<GraceRetryRequest>,
}

struct AcceptRouterInner {
    senders: StdMutex<HashMap<PublicKey, mpsc::Sender<(BoxedSessionStream, NoiseSession)>>>,
    transient_tombstones: StdMutex<HashMap<PublicKey, TransientTombstoneState>>,
    tombstone_gates: StdMutex<HashMap<PublicKey, Arc<StdMutex<()>>>>,
    transient_roster_refusals: StdMutex<HashSet<PublicKey>>,
    tombstone_retries: StdMutex<HashMap<PublicKey, VecDeque<LocalTombstoneRecord>>>,
    /// The map key is the active retry owner; queued requests are later failed
    /// foreground transitions that must run after that owner releases the key.
    roster_retries: StdMutex<HashMap<PublicKey, VecDeque<RosterRetryRequest>>>,
    grace_retries: StdMutex<HashMap<PublicKey, GraceRetryState>>,
    #[cfg(test)]
    grace_retry_spawns: AtomicU64,
    store: Arc<FedStore>,
    roster: Arc<RosterAuthority>,
    local_membership: Option<Arc<LocalMembershipAuthority>>,
}

impl AcceptRouter {
    #[cfg(test)]
    fn new(store: Arc<FedStore>) -> Self {
        Self::new_with_roster(store, RosterAuthority::new(), None)
    }

    fn new_with_roster(
        store: Arc<FedStore>,
        roster: Arc<RosterAuthority>,
        local_membership: Option<Arc<LocalMembershipAuthority>>,
    ) -> Self {
        Self {
            inner: Arc::new(AcceptRouterInner {
                senders: StdMutex::new(HashMap::new()),
                transient_tombstones: StdMutex::new(HashMap::new()),
                tombstone_gates: StdMutex::new(HashMap::new()),
                transient_roster_refusals: StdMutex::new(HashSet::new()),
                tombstone_retries: StdMutex::new(HashMap::new()),
                roster_retries: StdMutex::new(HashMap::new()),
                grace_retries: StdMutex::new(HashMap::new()),
                #[cfg(test)]
                grace_retry_spawns: AtomicU64::new(0),
                store,
                roster,
                local_membership,
            }),
        }
    }

    fn register(&self, pubkey: PublicKey, tx: mpsc::Sender<(BoxedSessionStream, NoiseSession)>) {
        self.inner
            .senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(pubkey, tx);
    }

    fn publish_roster_refusal(&self, pubkey: PublicKey) {
        self.inner
            .transient_roster_refusals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(pubkey);
    }

    fn confirm_roster_grant(&self, pubkey: PublicKey) {
        self.inner
            .transient_roster_refusals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pubkey);
    }

    fn tombstone_gate(&self, pubkey: PublicKey) -> Arc<StdMutex<()>> {
        self.inner
            .tombstone_gates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(pubkey)
            .or_insert_with(|| Arc::new(StdMutex::new(())))
            .clone()
    }

    fn publish_tombstone(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
    ) {
        let gate = self.tombstone_gate(pubkey);
        let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.publish_tombstone_locked(pubkey, supersession_generation, enrollment_id);
    }

    fn publish_tombstone_locked(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
    ) {
        let mut tombstones = self
            .inner
            .transient_tombstones
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = tombstones.entry(pubkey).or_default();
        match supersession_generation {
            Some(generation) => {
                state
                    .generations
                    .entry(generation)
                    .or_default()
                    .insert(enrollment_id.to_string());
            }
            // Missing or malformed capability metadata is a permanent local
            // refusal. It must not be treated as generation zero.
            None => state.legacy = true,
        }
    }

    fn publish_tombstone_and_admission(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
        admission: &PeerAdmission,
    ) {
        let gate = self.tombstone_gate(pubkey);
        let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.publish_tombstone_locked(pubkey, supersession_generation, enrollment_id);
        admission.publish_tombstone();
    }

    fn confirm_tombstone_durable(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
    ) {
        let gate = self.tombstone_gate(pubkey);
        let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut tombstones = self
            .inner
            .transient_tombstones
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(state) = tombstones.get_mut(&pubkey) else {
            return;
        };
        match supersession_generation {
            Some(generation) => {
                if let Some(enrollments) = state.generations.get_mut(&generation) {
                    enrollments.remove(enrollment_id);
                    if enrollments.is_empty() {
                        state.generations.remove(&generation);
                    }
                }
            }
            None => state.legacy = false,
        }
        if !state.legacy && state.generations.is_empty() {
            tombstones.remove(&pubkey);
        }
    }

    fn transiently_tombstoned(&self, pubkey: PublicKey) -> bool {
        self.inner
            .transient_tombstones
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&pubkey)
            .is_some_and(|state| state.legacy || !state.generations.is_empty())
    }

    fn reconcile_tombstone_and_admission(
        &self,
        pubkey: PublicKey,
        watermark: Option<u64>,
        admission: &PeerAdmission,
    ) -> bool {
        let gate = self.tombstone_gate(pubkey);
        let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut tombstones = self
            .inner
            .transient_tombstones
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let safe = tombstones.get_mut(&pubkey).is_none_or(|state| {
            if state.legacy
                || state
                    .generations
                    .keys()
                    .next_back()
                    .is_some_and(|generation| {
                        watermark.is_none_or(|watermark| *generation > watermark)
                    })
            {
                return false;
            }
            if let Some(watermark) = watermark {
                state
                    .generations
                    .retain(|generation, _| *generation > watermark);
            }
            !state.legacy && state.generations.is_empty()
        });
        if safe {
            tombstones.remove(&pubkey);
            admission.clear_tombstone();
        }
        safe
    }

    fn enqueue_roster_retry(&self, pubkey: PublicKey, request: RosterRetryRequest) -> bool {
        let mut retries = self
            .inner
            .roster_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match retries.entry(pubkey) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(VecDeque::new());
                true
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.get_mut().push_back(request);
                false
            }
        }
    }

    fn next_roster_retry(&self, pubkey: PublicKey) -> Option<RosterRetryRequest> {
        let mut retries = self
            .inner
            .roster_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let next = retries.get_mut(&pubkey).and_then(VecDeque::pop_front);
        if next.is_none() {
            retries.remove(&pubkey);
        }
        next
    }

    fn finish_roster_retries(&self, pubkey: PublicKey) {
        self.inner
            .roster_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pubkey);
    }

    fn enqueue_grace_retry(&self, pubkey: PublicKey, request: GraceRetryRequest) -> bool {
        let mut retries = self
            .inner
            .grace_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match retries.entry(pubkey) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(GraceRetryState {
                    active: request,
                    queued: None,
                });
                true
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                let already_tracked = state.active.expected_predecessor
                    == request.expected_predecessor
                    || state.queued.as_ref().is_some_and(|queued| {
                        queued.expected_predecessor == request.expected_predecessor
                    });
                let latest_version = state
                    .queued
                    .as_ref()
                    .unwrap_or(&state.active)
                    .expected_predecessor
                    .roster_version;
                if !already_tracked && request.expected_predecessor.roster_version > latest_version
                {
                    state.queued = Some(request);
                }
                false
            }
        }
    }

    fn next_grace_retry(
        &self,
        pubkey: PublicKey,
        completed: &GraceRetryRequest,
    ) -> Option<GraceRetryRequest> {
        let mut retries = self
            .inner
            .grace_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let next = retries.get_mut(&pubkey).and_then(|state| {
            if state.active != *completed {
                return None;
            }
            let next = state.queued.take()?;
            state.active = next.clone();
            Some(next)
        });
        if next.is_none()
            && retries
                .get(&pubkey)
                .is_some_and(|state| state.active == *completed)
        {
            retries.remove(&pubkey);
        }
        next
    }

    fn finish_grace_retry(&self, pubkey: PublicKey) {
        self.inner
            .grace_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pubkey);
    }

    #[cfg(test)]
    fn grace_retry_counts(&self) -> (usize, u64) {
        let owners = self
            .inner
            .grace_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let spawns = self.inner.grace_retry_spawns.load(Ordering::SeqCst);
        (owners, spawns)
    }

    fn enqueue_tombstone_retry(&self, pubkey: PublicKey, record: LocalTombstoneRecord) -> bool {
        let mut retries = self
            .inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match retries.entry(pubkey) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(VecDeque::new());
                true
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if !entry.get().contains(&record) {
                    entry.get_mut().push_back(record);
                }
                false
            }
        }
    }

    fn next_tombstone_retry(
        &self,
        pubkey: PublicKey,
        completed: &LocalTombstoneRecord,
    ) -> Option<LocalTombstoneRecord> {
        let mut retries = self
            .inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let next = retries.get_mut(&pubkey).and_then(|queue| {
            queue.retain(|record| record != completed);
            queue.pop_front()
        });
        if next.is_none() {
            retries.remove(&pubkey);
        }
        next
    }

    fn finish_tombstone_retry(&self, pubkey: PublicKey) {
        self.inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pubkey);
    }

    pub fn pinned_keys(&self) -> Vec<PublicKey> {
        self.inner
            .senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect()
    }

    pub fn route(&self, stream: TcpStream, session: NoiseSession) {
        let peer_static = session.peer_static();
        let _local_barrier = self
            .inner
            .local_membership
            .as_ref()
            .map(|authority| authority.admission_barrier());
        if self
            .inner
            .local_membership
            .as_ref()
            .is_some_and(|authority| !authority.gate().allows_new)
        {
            return;
        }
        if self.transiently_tombstoned(peer_static)
            || self
                .inner
                .transient_roster_refusals
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains(&peer_static)
        {
            return;
        }
        match self.inner.store.rdv_is_tombstoned(peer_static) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                log::error!(
                    "tombstone lookup for accepted peer {} failed: {e}",
                    peer_static.fingerprint()
                );
                // Fail closed: a lookup error must never admit a possibly-revoked peer.
                return;
            }
        }
        match self.inner.store.roster_entry(peer_static) {
            Ok(Some(entry))
                if !entry.effective_verified()
                    || !self.inner.roster.org_session_admission_fresh(
                        peer_static,
                        &entry,
                        unix_now_ms(),
                    ) =>
            {
                return;
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                log::warn!(
                    "accepted peer {} has no roster authority; refusing connection",
                    peer_static.fingerprint()
                );
                return;
            }
            Err(error) => {
                log::error!(
                    "roster lookup for accepted peer {} failed: {error}",
                    peer_static.fingerprint()
                );
                return;
            }
        }
        let sender = self
            .inner
            .senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer_static)
            .cloned();
        if let Some(tx) = sender {
            // try_send: a peer runtime mid-session refuses extra accepts by
            // dropping them (bounded at 2 queued, §3.5 tolerance).
            let _ = tx.try_send((Box::new(stream), session));
        }
    }
}

impl RendezvousRuntime {
    fn new(shared: Arc<Shared>, router: AcceptRouter) -> Self {
        Self {
            shared,
            router,
            peers: Arc::new(StdMutex::new(HashMap::new())),
            #[cfg(test)]
            before_peer_insert: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            before_candidate_refresh: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            after_roster_downgrade: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            before_grace_cas: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            live_candidate_applications: Arc::new(AtomicU64::new(0)),
        }
    }

    #[cfg(test)]
    fn set_before_peer_insert_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_peer_insert
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_before_peer_insert_hook(&self) {
        let hook = self
            .before_peer_insert
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_before_candidate_refresh_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_candidate_refresh
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_before_candidate_refresh_hook(&self) {
        let hook = self
            .before_candidate_refresh
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_after_roster_downgrade_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_roster_downgrade
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_after_roster_downgrade_hook(&self) {
        let hook = self
            .after_roster_downgrade
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    fn set_before_grace_cas_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        *self
            .before_grace_cas
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestStageWait { entered, release });
    }

    #[cfg(test)]
    async fn wait_before_grace_cas(&self) {
        let wait = self
            .before_grace_cas
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    fn add_peer_runtime(&self, peer: Peer, origin: PeerOrigin) -> PeerRuntime {
        let peer = Arc::new(peer);
        // Seed the health row when the peer is DECLARED, not when it first
        // reports. Every other insertion happens inside the dial loop, so a peer
        // that has not reached it yet -- or whose task died before it did -- was
        // absent from the map entirely, and `status()` then computed over the
        // peers that happened to report rather than the peers that were
        // configured. An aggregate derived from survivors reads healthy for the
        // wrong reason: it is a claim about everything present, when everything
        // present is not everything expected. `awaiting_dial` is the honest
        // initial state and is classified NEUTRAL, so seeding it cannot fabricate
        // a Failing verdict for a peer that has simply not started yet.
        self.shared.health.set(&peer.name, "awaiting_dial");
        let (accepted_tx, accepted_rx) = mpsc::channel(2);
        let (control_tx, control_rx) = mpsc::channel(16);
        let admission = PeerAdmission::new_for_peer_with_reconnect_authority_and_local(
            Arc::clone(&self.shared.store),
            peer.public_key,
            Arc::clone(&self.shared.health),
            peer.name.clone(),
            peer.max_body_bytes,
            Arc::clone(&self.shared.roster),
            self.shared.shutdown.clone(),
            Arc::clone(&self.shared.local_membership),
        );
        let roster_entry = match self.shared.store.roster_entry(peer.public_key) {
            Ok(Some(entry)) => Some(entry),
            Ok(None) => self.shared.roster.entry(peer.public_key),
            Err(error) => {
                log::error!(
                    "roster lookup during peer creation failed for {}; refusing peer: {error}",
                    peer.public_key.fingerprint()
                );
                None
            }
        };
        if let Some(entry) = roster_entry {
            self.shared.roster.publish(peer.public_key, entry.clone());
            let verified = entry.effective_verified();
            if verified {
                admission.publish_roster_entry(entry.clone());
            } else {
                admission.publish_roster_downgrade(entry.clone());
            }
            // This authority is not registered or reachable yet. Reconstruct a
            // roster-derived pending transition now so restart cannot publish a
            // stale broader durable exposure before the retry worker starts.
            admission.prime_exposure_retry_from_roster(&entry, &peer.expose);
            if verified {
                self.router.confirm_roster_grant(peer.public_key);
            } else {
                self.router.publish_roster_refusal(peer.public_key);
            }
        }
        #[cfg(test)]
        if origin == PeerOrigin::RendezvousDiscovered
            && self.shared.roster.entry(peer.public_key).is_none()
        {
            admission.publish_roster_downgrade(RosterEntry::local(LocalTrust::Pending, 1));
        }
        if self.router.transiently_tombstoned(peer.public_key) {
            admission.publish_tombstone();
        }
        self.router.register(peer.public_key, accepted_tx);
        #[cfg(test)]
        self.run_before_peer_insert_hook();
        self.peers.lock().unwrap_or_else(|p| p.into_inner()).insert(
            peer.public_key,
            RendezvousPeerEntry {
                admission: Arc::clone(&admission),
                control: PeerControlHandle { tx: control_tx },
                origin,
            },
        );
        // Close both creation windows without nesting the peer-map and gate
        // locks: transient publication covers a failed append; durable lookup
        // covers a successful append whose transient gate was already cleared.
        let tombstoned = self.router.transiently_tombstoned(peer.public_key)
            || match self.shared.store.rdv_is_tombstoned(peer.public_key) {
                Ok(tombstoned) => tombstoned,
                Err(error) => {
                    log::error!(
                        "tombstone lookup after peer insertion failed for {}: {error}; refusing peer",
                        peer.public_key.fingerprint()
                    );
                    true
                }
            };
        if tombstoned {
            admission.publish_tombstone();
        }
        let runtime = PeerRuntime {
            shared: Arc::clone(&self.shared),
            peer,
            origin,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        };
        reconcile_tombstone_inner(
            &self.shared.store,
            &self.peers,
            &self.router,
            runtime.peer.public_key,
        );
        runtime
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Publish a row during the replay-before-bind barrier. No durable write is
    /// performed here because the row was loaded from the durable store.
    pub fn publish_roster_entry_startup(&self, pubkey: PublicKey, entry: RosterEntry) {
        self.shared.roster.publish(pubkey, entry.clone());
        if pubkey == self.shared.keypair.public() {
            let hard_fence = matches!(
                entry.provenance,
                Provenance::OrgGrant(OrgMembership::Tombstoned)
            );
            let _ = self.shared.local_membership.publish_entry(entry);
            if !self.shared.local_membership.allows_new() {
                self.publish_local_membership_to_peers(hard_fence);
            }
            return;
        }
        if let Some(peer) = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
        {
            if entry.effective_verified() {
                peer.admission.publish_roster_entry(entry);
                self.router.confirm_roster_grant(pubkey);
            } else {
                peer.admission.publish_roster_downgrade(entry);
                self.router.publish_roster_refusal(pubkey);
            }
        }
    }

    fn publish_local_membership_to_peers(&self, hard_fence: bool) {
        let peers = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()))
            .collect::<Vec<_>>();
        for (admission, _) in &peers {
            admission.publish_local_membership_downgrade(hard_fence);
        }
        for (_, control) in peers {
            control.try_send(PeerControl::LocalMembershipChanged { hard_fence });
        }
    }

    fn latch_local_membership(&self, entry: RosterEntry, hard_fence: bool) -> bool {
        let Some(_) = self
            .shared
            .local_membership
            .latch_downgrade(entry.clone(), hard_fence)
        else {
            return false;
        };
        self.shared
            .roster
            .publish(self.shared.keypair.public(), entry);
        self.publish_local_membership_to_peers(hard_fence);
        true
    }

    pub fn publish_local_tombstone_startup(&self, record: &LocalTombstoneRecord) {
        if PublicKey::from_hex(&record.x25519_pubkey_hex).ok() == Some(self.shared.keypair.public())
        {
            let entry = self
                .shared
                .local_membership
                .snapshot()
                .entry
                .unwrap_or_else(|| RosterEntry::local(LocalTrust::Pending, 0));
            let _ = self.shared.local_membership.latch_downgrade(entry, true);
            self.publish_local_membership_to_peers(true);
            // Announce on EVERY boot, not just the one where the tombstone
            // arrived. An operator restarting a daemon that mysteriously serves
            // nothing is the likeliest moment for this to be discovered, and it
            // is exactly the moment the old behaviour said nothing at all.
            log::error!(
                "LOCAL DEVICE KEY {} IS TOMBSTONED (enrollment {}): starting with federation \
                 refused. This key can never be un-fenced. To serve again, mint a NEW key \
                 (`ck callosum keygen`), enroll it, and repoint device_key_path -- re-enrolling \
                 this key file will not clear the fence.",
                self.shared.keypair.public().fingerprint(),
                record.enrollment_id
            );
        }
    }

    pub fn effective_verified(&self, pubkey: PublicKey) -> Option<bool> {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| entry.admission.effective_verified())
    }

    #[cfg(test)]
    pub(crate) fn new_session_allowed_for_test(&self, pubkey: PublicKey) -> Option<bool> {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| entry.admission.new_session_allowed())
    }

    #[cfg(test)]
    pub(crate) fn tombstoned_for_test(&self, pubkey: PublicKey) -> Option<bool> {
        self.peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&pubkey)
            .map(|entry| entry.admission.is_tombstoned())
    }

    /// Arm the final-install gate with the result of the pure transport
    /// predicate. The caller must invoke this after Noise exposes the live
    /// static and before the matching session generation is installed.
    pub fn hold_org_transport_admission(
        &self,
        pubkey: PublicKey,
        generation: u64,
        result: Result<OrgTransportAdmission, OrgBindingRefusal>,
    ) -> bool {
        let admission = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| Arc::clone(&entry.admission));
        let Some(admission) = admission else {
            return false;
        };
        admission.hold_org_transport_result(generation, result);
        true
    }

    /// Hold a predicate result before `bind_session` allocates its generation.
    /// This is the preferred adapter seam because it lets the final-install
    /// path reject before creating a session driver or exposing a provider.
    pub fn hold_pending_org_transport_admission(
        &self,
        pubkey: PublicKey,
        result: Result<OrgTransportAdmission, OrgBindingRefusal>,
    ) -> bool {
        let admission = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| Arc::clone(&entry.admission));
        let Some(admission) = admission else {
            return false;
        };
        admission.hold_pending_org_transport_result(result);
        true
    }

    /// Run the pure predicate and arm the pending generation atomically from
    /// the caller's perspective. A refusal is held just like an admission so
    /// the final-install boundary cannot accidentally fall back to JWT-only.
    pub fn verify_and_hold_org_transport_admission(
        &self,
        pubkey: PublicKey,
        inputs: OrgTransportBindingInputs<'_>,
    ) -> Result<OrgTransportAdmission, OrgBindingRefusal> {
        let result = verify_org_transport_binding(inputs);
        if !self.hold_pending_org_transport_admission(pubkey, result.clone()) {
            return Err(OrgBindingRefusal::BadBinding(
                "org transport peer runtime is not registered".to_string(),
            ));
        }
        result
    }

    /// Publish the in-memory half of a supersession decision computed in the
    /// authoritative registry transaction. The durable Pending trust reset has
    /// already completed before that transaction can return a clearable result.
    fn apply_supersession_reconciliation(&self, reconciliation: RdvSupersessionReconciliation) {
        let pubkey = reconciliation.pubkey;
        match reconciliation.disposition {
            RdvSupersessionDisposition::Clearable {
                superseded_through_generation,
            } => {
                let target = self
                    .peers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&pubkey)
                    .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
                let Some((admission, control)) = target else {
                    return;
                };
                if self.router.reconcile_tombstone_and_admission(
                    pubkey,
                    Some(superseded_through_generation),
                    &admission,
                ) {
                    control.try_send(PeerControl::TombstoneCleared);
                }
            }
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation,
                enrollment_id,
            } => {
                let admission = self
                    .peers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&pubkey)
                    .map(|peer| Arc::clone(&peer.admission));
                if let Some(admission) = admission {
                    self.router.publish_tombstone_and_admission(
                        pubkey,
                        supersession_generation,
                        &enrollment_id,
                        &admission,
                    );
                } else {
                    self.router
                        .publish_tombstone(pubkey, supersession_generation, &enrollment_id);
                }
            }
            RdvSupersessionDisposition::ValidationFailed { reason } => {
                log::error!(
                    "tombstone history validation failed for {}: {reason}; refusal remains active",
                    pubkey.fingerprint()
                );
                let admission = self
                    .peers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&pubkey)
                    .map(|peer| Arc::clone(&peer.admission));
                if let Some(admission) = admission {
                    self.router
                        .publish_tombstone_and_admission(pubkey, None, "", &admission);
                } else {
                    self.router.publish_tombstone(pubkey, None, "");
                }
            }
        }
    }

    /// Close the roster trust axis before the supersession watermark can open
    /// the durable tombstone axis. `apply_roster_change` is deliberately used
    /// rather than publishing the roster directly so every consumer and the
    /// peer control loop observe the downgrade before the commit returns.
    async fn reset_reenrolled_peer(&self, pubkey: PublicKey, enrollment_id: &str) -> bool {
        let current = self
            .shared
            .store
            .roster_entry(pubkey)
            .ok()
            .flatten()
            .or_else(|| self.shared.roster.entry(pubkey));
        let mut pending = RosterEntry::local(
            LocalTrust::Pending,
            current.as_ref().map_or(0, |entry| entry.roster_version),
        );
        pending.reenrollment_enrollment_id = Some(enrollment_id.to_string());
        let committed = self.apply_roster_change(pubkey, pending).await;
        #[cfg(test)]
        if committed {
            self.run_after_roster_downgrade_hook();
        }
        committed
    }

    async fn prepare_reenrollment_reset(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
        reenrolled_after_tombstone: bool,
    ) -> Result<bool, StoreError> {
        if reenrolled_after_tombstone
            && (supersession_generation.is_none() || enrollment_id.is_empty())
        {
            return Err(StoreError::Backend(
                "sticky re-enrollment row requires enrollment_id and supersession generation"
                    .into(),
            ));
        }
        let Some(generation) = supersession_generation else {
            return Ok(true);
        };
        match self.shared.store.rdv_reenrollment_reset_requirement(
            pubkey,
            generation,
            enrollment_id,
            reenrolled_after_tombstone,
        )? {
            RdvReenrollmentResetRequirement::NotRequired => Ok(true),
            RdvReenrollmentResetRequirement::ValidationFailed { reason } => {
                // The authoritative transaction retains this peer's refusal and
                // returns a peer-local failure, so valid peers can still commit.
                log::error!(
                    "tombstone history preflight failed for {}: {reason}; retaining refusal",
                    pubkey.fingerprint()
                );
                Ok(true)
            }
            RdvReenrollmentResetRequirement::Required => {
                if enrollment_id.is_empty() {
                    return Err(StoreError::Backend(
                        "authoritative supersession row has no enrollment_id".into(),
                    ));
                }
                Ok(self.reset_reenrolled_peer(pubkey, enrollment_id).await)
            }
        }
    }

    pub async fn apply_registry_row(
        &self,
        row: &RegistryRow,
        authoritative_server_seq: u64,
    ) -> Result<(), StoreError> {
        let Ok(pubkey) = PublicKey::from_hex(&row.x25519_pubkey_hex) else {
            log::warn!(
                "rendezvous registry row with invalid X25519 key ignored: {}",
                row.x25519_pubkey_hex
            );
            return Ok(());
        };
        if pubkey == self.shared.keypair.public() {
            return Ok(());
        }
        let supersession_generation = row
            .supersession_generation
            .as_ref()
            .map(DecimalString::parse_u64)
            .transpose();
        let supersession_generation = match supersession_generation {
            Ok(generation) => generation,
            Err(error) => {
                log::warn!(
                    "could not validate authoritative registry row for {}: {error}",
                    pubkey.fingerprint()
                );
                if row.reenrolled_after_tombstone {
                    return Err(StoreError::Backend(format!(
                        "sticky re-enrollment row has invalid supersession generation: {error}"
                    )));
                }
                return Ok(());
            }
        };
        let reset_ready = self
            .prepare_reenrollment_reset(
                pubkey,
                supersession_generation,
                &row.enrollment_id,
                row.reenrolled_after_tombstone,
            )
            .await?;
        if !reset_ready {
            return Err(StoreError::Backend(format!(
                "authoritative re-enrollment reset for {} was not durable",
                pubkey.fingerprint()
            )));
        }
        let reconciliation = self.shared.store.rdv_apply_authoritative_registry_row(
            pubkey,
            &row.candidates,
            supersession_generation,
            supersession_generation.map(|_| row.enrollment_id.as_str()),
            authoritative_server_seq,
            row.reenrolled_after_tombstone,
        )?;
        if let Some(reconciliation) = reconciliation {
            self.apply_supersession_reconciliation(reconciliation);
        }
        self.notify_registry_row_with_pubkey(row, pubkey).await;
        Ok(())
    }

    pub(crate) async fn notify_registry_row(&self, row: &RegistryRow) {
        let Ok(pubkey) = PublicKey::from_hex(&row.x25519_pubkey_hex) else {
            log::warn!(
                "rendezvous registry row with invalid X25519 key ignored: {}",
                row.x25519_pubkey_hex
            );
            return;
        };
        if pubkey == self.shared.keypair.public() {
            return;
        }
        self.notify_registry_row_with_pubkey(row, pubkey).await;
    }

    async fn notify_registry_row_with_pubkey(&self, row: &RegistryRow, pubkey: PublicKey) {
        let existing_control = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| entry.control.clone());
        if let Some(control) = existing_control {
            // The peer already has a runtime (a static profile peer, or one
            // discovered earlier). Wake it so it re-reads the candidates we just
            // persisted — otherwise a peer that started with no dialable
            // candidate stays parked in `awaiting_dial` forever.
            #[cfg(test)]
            self.run_before_candidate_refresh_hook();
            control.send(PeerControl::CandidatesRefreshed).await;
            return;
        }
        let peer = synthetic_peer_from_registry(&self.shared, pubkey, row);
        let runtime = self.add_peer_runtime(peer, PeerOrigin::RendezvousDiscovered);
        tokio::spawn(runtime.run());
    }

    /// Reconcile a verified registry snapshot as authoritative account state.
    /// Candidate rows are session-state overlays, so absence withdraws them even
    /// when the corresponding static profile peer remains configured locally.
    pub async fn apply_registry_snapshot(
        &self,
        rows: &[RegistryRow],
        authoritative_server_seq: u64,
    ) -> bool {
        let parsed = rows
            .iter()
            .filter_map(|row| {
                PublicKey::from_hex(&row.x25519_pubkey_hex)
                    .ok()
                    .map(|pubkey| (pubkey, row))
            })
            .collect::<Vec<_>>();
        let present = parsed
            .iter()
            .map(|(pubkey, _)| *pubkey)
            .collect::<HashSet<_>>();
        let parsed_generations = parsed
            .iter()
            .map(|(pubkey, row)| {
                let generation = row
                    .supersession_generation
                    .as_ref()
                    .map(DecimalString::parse_u64)
                    .transpose()
                    .map_err(|error| {
                        StoreError::Backend(format!(
                            "registry supersession generation is invalid: {error}"
                        ))
                    })?;
                Ok((*pubkey, *row, generation))
            })
            .collect::<Result<Vec<_>, StoreError>>();

        let mut reset_ready = true;
        let authoritative_rows = match parsed_generations {
            Ok(parsed_generations) => {
                for (pubkey, row, generation) in &parsed_generations {
                    if *pubkey == self.shared.keypair.public() {
                        continue;
                    }
                    match self
                        .prepare_reenrollment_reset(
                            *pubkey,
                            *generation,
                            &row.enrollment_id,
                            row.reenrolled_after_tombstone,
                        )
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            reset_ready = false;
                            log::warn!(
                                "authoritative re-enrollment reset for {} was not durable",
                                pubkey.fingerprint()
                            );
                        }
                        Err(error) => {
                            reset_ready = false;
                            log::warn!(
                                "could not prepare authoritative re-enrollment for {}: {error}",
                                pubkey.fingerprint()
                            );
                        }
                    }
                }
                if !reset_ready {
                    None
                } else {
                    Some(
                        parsed_generations
                            .iter()
                            .map(|(pubkey, row, generation)| {
                                let candidates = if *pubkey == self.shared.keypair.public() {
                                    &[][..]
                                } else {
                                    row.candidates.as_slice()
                                };
                                (
                                    *pubkey,
                                    candidates,
                                    *generation,
                                    generation.map(|_| row.enrollment_id.as_str()),
                                    row.reenrolled_after_tombstone
                                        && *pubkey != self.shared.keypair.public(),
                                )
                            })
                            .collect::<Vec<_>>(),
                    )
                }
            }
            Err(error) => {
                log::warn!("could not validate rendezvous registry snapshot: {error}");
                None
            }
        };
        let persisted = match authoritative_rows {
            Some(authoritative_rows) => {
                match self.shared.store.rdv_apply_authoritative_registry_snapshot(
                    &authoritative_rows,
                    authoritative_server_seq,
                ) {
                    Ok(reconciliations) => {
                        for reconciliation in reconciliations {
                            if reconciliation.pubkey != self.shared.keypair.public() {
                                self.apply_supersession_reconciliation(reconciliation);
                            }
                        }
                        true
                    }
                    Err(error) => {
                        log::warn!("could not persist rendezvous registry snapshot: {error}");
                        false
                    }
                }
            }
            None => false,
        };

        let withdrawals = {
            let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            let absent = peers
                .iter()
                .filter(|(pubkey, entry)| {
                    !present.contains(pubkey) && entry.origin == PeerOrigin::RendezvousDiscovered
                })
                .map(|(pubkey, entry)| (*pubkey, entry.control.clone()))
                .collect::<Vec<_>>();
            for (pubkey, _) in &absent {
                peers.remove(pubkey);
            }
            peers
                .iter()
                .filter(|(pubkey, _)| !present.contains(pubkey))
                .map(|(pubkey, entry)| (*pubkey, entry.control.clone()))
                .chain(absent)
                .collect::<Vec<_>>()
        };
        for (pubkey, control) in withdrawals {
            log::info!(
                "withdrawing rendezvous state for peer {} absent from authoritative snapshot",
                pubkey.fingerprint()
            );
            control.send(PeerControl::SnapshotWithdrawn).await;
        }
        persisted
    }

    pub async fn apply_live_candidates(&self, pubkey: PublicKey, candidates: Vec<Candidate>) {
        let control = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| entry.control.clone());
        if let Some(control) = control {
            #[cfg(test)]
            self.live_candidate_applications
                .fetch_add(1, Ordering::SeqCst);
            control.send(PeerControl::LiveCandidates(candidates)).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn live_candidate_application_count(&self) -> u64 {
        self.live_candidate_applications.load(Ordering::SeqCst)
    }

    pub async fn apply_relay_grant(&self, ticket: RelayGrantTicket) {
        let pubkey = match PublicKey::from_hex(&ticket.grant.peer) {
            Ok(pubkey) => pubkey,
            Err(e) => {
                log::warn!("relay_grant peer is not a public key: {e}");
                return;
            }
        };
        let control = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| entry.control.clone());
        if let Some(control) = control {
            control
                .send(PeerControl::RelayGrant(Box::new(ticket)))
                .await;
        } else {
            log::warn!("relay_grant for unknown peer {}", pubkey.fingerprint());
        }
    }

    /// Reconcile one durable roster projection. Downgrades publish the
    /// fail-closed in-memory authority before committing; grants commit first.
    pub async fn apply_roster_change(&self, pubkey: PublicKey, new_entry: RosterEntry) -> bool {
        self.apply_roster_change_with_freshness(pubkey, new_entry, None)
            .await
    }

    async fn apply_roster_change_with_freshness(
        &self,
        pubkey: PublicKey,
        mut new_entry: RosterEntry,
        freshness_generation: Option<u64>,
    ) -> bool {
        // A retry may write only if this exact durable predecessor is still
        // current. Keep the full row identity, not only membership_epoch, because
        // entries can share an epoch while differing in provenance, and a
        // re-enrollment may legitimately reset trust to Local(Pending).
        let durable_predecessor = self.shared.store.roster_entry(pubkey);
        let current = durable_predecessor
            .as_ref()
            .ok()
            .and_then(Clone::clone)
            .or_else(|| self.shared.roster.entry(pubkey));
        if let Some(current) = current {
            if new_entry.roster_version <= current.roster_version {
                new_entry.roster_version = current
                    .roster_version
                    .checked_add(1)
                    .expect("roster_version exhausted");
            }
        }
        let target = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| (Arc::clone(&entry.admission), entry.control.clone()));
        let local = pubkey == self.shared.keypair.public();
        let downgrade = !new_entry.effective_verified();
        if downgrade {
            if local {
                let hard_fence = matches!(
                    new_entry.provenance,
                    Provenance::OrgGrant(OrgMembership::Tombstoned)
                );
                if !self.latch_local_membership(new_entry.clone(), hard_fence) {
                    return false;
                }
            } else {
                self.shared.roster.publish(pubkey, new_entry.clone());
                self.router.publish_roster_refusal(pubkey);
                if let Some((admission, control)) = target.as_ref() {
                    admission.publish_roster_downgrade(new_entry.clone());
                    control.try_send(PeerControl::RosterChanged(new_entry.clone()));
                }
            }
        }

        let committed = match self
            .shared
            .store
            .roster_commit_with_exposure(pubkey, new_entry.clone())
        {
            Ok((entry, _carried_exposure)) => {
                self.shared.roster.publish(pubkey, entry.clone());
                if local {
                    let _ = self.shared.local_membership.publish_entry(entry.clone());
                }
                if let Some((admission, control)) = target {
                    if downgrade {
                        admission.publish_roster_downgrade(entry.clone());
                    } else {
                        admission.publish_roster_entry(entry.clone());
                        self.router.confirm_roster_grant(pubkey);
                    }
                    control.try_send(PeerControl::RosterChanged(entry));
                } else if !downgrade && !local {
                    self.router.confirm_roster_grant(pubkey);
                }
                true
            }
            Err(error) => {
                log::error!(
                    "could not persist roster change for {}; refusal remains active: {error}",
                    pubkey.fingerprint()
                );
                match durable_predecessor {
                    Ok(expected_predecessor) => self.spawn_roster_retry(
                        pubkey,
                        new_entry.clone(),
                        expected_predecessor,
                        freshness_generation,
                    ),
                    Err(predecessor_error) => log::error!(
                        "could not capture a safe roster retry predecessor for {}: {predecessor_error}",
                        pubkey.fingerprint()
                    ),
                }
                false
            }
        };
        if committed {
            if let Some(generation) = freshness_generation {
                self.shared.roster.mark_fresh(pubkey, generation);
            }
            self.reconcile_exposure_for_roster(pubkey, &new_entry).await;
            reconcile_tombstone_inner(&self.shared.store, &self.peers, &self.router, pubkey);
        }
        committed
    }

    /// Deliver the authority-asserted exposure claim from the peer-join
    /// handshake to the peer authority. The claim source is not present in the
    /// current epoch-push wire path, so that path uses the explicit
    /// AbsentMember schema-violation view rather than guessing a withdrawal or
    /// static fallback.
    pub async fn reconcile_exposure(
        &self,
        pubkey: PublicKey,
        claims: MemberExposureClaims,
    ) -> bool {
        let admission = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|peer| Arc::clone(&peer.admission));
        let Some(admission) = admission else {
            return false;
        };
        let static_expose = self
            .shared
            .profile
            .peers
            .iter()
            .find(|peer| peer.public_key == pubkey)
            .map_or_else(Vec::new, |peer| peer.expose.clone());
        admission.reconcile_exposure(claims, &static_expose).await
    }

    /// Reconcile the precompiled claim from a decoded org-grant A2.
    ///
    /// Bundle and single-subject refresh consumers should call this method after
    /// authenticating the A2 and computing `has_org_membership`. A malformed or
    /// structurally unsupported exposure field is an indeterminate delivery, so
    /// it is converted to `AbsentMember` and the durable reconcile remains a
    /// no-change. It must never become `AbsentNoMember`, which would widen to a
    /// static profile while authority delivery is failing.
    pub async fn reconcile_exposure_from_a2_claim(
        &self,
        pubkey: PublicKey,
        a2: &serde_json::Value,
        has_org_membership: bool,
    ) -> bool {
        let claims = match parse_a2_member_exposure_claims(a2, has_org_membership) {
            Ok(claims) => claims,
            Err(error) => {
                log::error!(
                    "malformed federation_exposure claim for {}; retaining durable authority: {error}",
                    pubkey.fingerprint()
                );
                // Parse failure is no-change regardless of the membership fact:
                // failed authority delivery must not synthesize static fallback.
                MemberExposureClaims::from_claim(None, true)
            }
        };
        self.reconcile_exposure(pubkey, claims).await
    }

    async fn reconcile_exposure_for_roster(&self, pubkey: PublicKey, entry: &RosterEntry) {
        let has_membership = matches!(
            entry.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        );
        // This roster-only path has no A2 claim source in the current repository:
        // the rendezvous epoch-push and assertion-refresh messages carry
        // membership lifecycle data, not the signed federation_exposure claim.
        // Keep AbsentMember here until a bundle/refresh caller supplies the
        // decoded A2 through reconcile_exposure_from_a2_claim; treating omission
        // as AbsentNoMember would widen an active member to static exposure.
        let claims = MemberExposureClaims::from_claim(None, has_membership);
        let _ = self.reconcile_exposure(pubkey, claims).await;
    }

    fn spawn_roster_retry(
        &self,
        pubkey: PublicKey,
        entry: RosterEntry,
        expected_predecessor: Option<RosterEntry>,
        freshness_generation: Option<u64>,
    ) {
        let initial = RosterRetryRequest {
            desired: entry,
            expected_predecessor,
            freshness_generation,
        };
        if !self.router.enqueue_roster_retry(pubkey, initial.clone()) {
            return;
        }
        let runtime = self.clone();
        tokio::spawn(async move {
            let outage_predecessor = initial.expected_predecessor.clone();
            let mut request = initial;
            let mut request_is_outage_chain = true;
            let mut chain_tip = None;
            loop {
                let mut backoff = TOMBSTONE_RETRY_INITIAL;
                let outcome = loop {
                    tokio::select! {
                        () = sleep(backoff) => {}
                        () = runtime.shared.shutdown.cancelled() => {
                            runtime.router.finish_roster_retries(pubkey);
                            return;
                        }
                    }
                    match runtime.shared.store.roster_commit_retry_with_exposure(
                        pubkey,
                        request.desired.clone(),
                        request.expected_predecessor.as_ref(),
                    ) {
                        Ok(outcome) => break outcome,
                        Err(error) => {
                            log::error!(
                                "roster retry for {} failed: {error}",
                                pubkey.fingerprint()
                            );
                            backoff = (backoff * 2).min(TOMBSTONE_RETRY_CAP);
                        }
                    }
                };

                let applied = match outcome {
                    RosterRetryCommit::Applied { entry, .. } => {
                        let downgrade = !entry.effective_verified();
                        let local = pubkey == runtime.shared.keypair.public();
                        runtime.shared.roster.publish(pubkey, entry.clone());
                        if local {
                            let _ = runtime.shared.local_membership.publish_entry(entry.clone());
                        }
                        let target = runtime
                            .peers
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .get(&pubkey)
                            .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
                        if let Some((admission, control)) = target {
                            if downgrade {
                                runtime.router.publish_roster_refusal(pubkey);
                                admission.publish_roster_downgrade(entry.clone());
                            } else {
                                admission.publish_roster_entry(entry.clone());
                                runtime.router.confirm_roster_grant(pubkey);
                            }
                            control.try_send(PeerControl::RosterChanged(entry.clone()));
                        } else if downgrade && !local {
                            runtime.router.publish_roster_refusal(pubkey);
                        } else if !downgrade && !local {
                            runtime.router.confirm_roster_grant(pubkey);
                        }
                        if let Some(generation) = request.freshness_generation {
                            runtime.shared.roster.mark_fresh(pubkey, generation);
                        }
                        runtime.reconcile_exposure_for_roster(pubkey, &entry).await;
                        reconcile_tombstone_inner(
                            &runtime.shared.store,
                            &runtime.peers,
                            &runtime.router,
                            pubkey,
                        );
                        Some(entry)
                    }
                    RosterRetryCommit::Superseded => None,
                };

                if request_is_outage_chain {
                    // Retain an applied row as the next predecessor. A superseded
                    // outcome stores None, so later requests cannot inherit an
                    // authority row that this retry did not commit.
                    chain_tip = applied;
                }

                let Some(mut next) = runtime.router.next_roster_retry(pubkey) else {
                    return;
                };
                // Every transition queued during one write outage observed the
                // same original durable row. Chain all of those requests through
                // the latest applied row. A request that observed another durable
                // predecessor remains untouched so its exact CAS can reject an
                // unrelated intervening commit.
                request_is_outage_chain =
                    next.expected_predecessor == outage_predecessor && chain_tip.is_some();
                if request_is_outage_chain {
                    next.expected_predecessor = chain_tip.clone();
                }
                request = next;
            }
        });
    }

    /// Apply the verified inner epoch-push payload for the device represented by
    /// this runtime. The rendezvous envelope has already authenticated the
    /// worker; this method deliberately does not verify the inner JWS again.
    pub async fn apply_epoch_push(
        &self,
        pubkey: PublicKey,
        claims: EpochPushClaims,
    ) -> EpochPushDisposition {
        let freshness_generation = self.shared.roster.reconnect_generation();
        let current = self
            .shared
            .roster
            .entry(pubkey)
            .or_else(|| self.shared.store.roster_entry(pubkey).ok().flatten());

        // An epoch push revokes ORGANIZATION membership. A locally-trusted peer
        // has no org membership to revoke, so the push — and the severity maximum
        // below — must leave local trust untouched rather than converting it into
        // an org downgrade. Acknowledge without effect so the control session is
        // undisturbed.
        if matches!(
            current.as_ref().map(|entry| &entry.provenance),
            Some(Provenance::Local(_))
        ) {
            return EpochPushDisposition::Idempotent;
        }

        // The pushed reason maps to a remediation. Severity is a monotone
        // high-water mark (OrgMembership::severity_rank): a later, weaker push may
        // advance the epoch but must never undo a stronger earlier remediation.
        let pushed_membership = match claims.reason {
            EpochPushReason::Revoked => OrgMembership::Suspended,
            EpochPushReason::Compromised => OrgMembership::Tombstoned,
            EpochPushReason::OrgDissolved => OrgMembership::Dissolved,
        };

        if let Some(current) = &current {
            if let Some(recorded) = current.membership_epoch {
                if claims.new_epoch < recorded {
                    log::error!(
                        "refusing epoch push rollback for {}: {} < {}",
                        pubkey.fingerprint(),
                        claims.new_epoch,
                        recorded
                    );
                    return EpochPushDisposition::Refused;
                }
                if claims.new_epoch == recorded {
                    // Equal epoch: freshness is unchanged, but the reason may
                    // differ. A differing reason at the same epoch is
                    // producer/conflict evidence. Keep the stronger remediation,
                    // never downgrade, and never surface an error that could
                    // poison-loop the control session. A strictly stronger pushed
                    // severity falls through to the write path so the upgrade is
                    // durably applied; a weaker or equal push is an acknowledged
                    // no-op.
                    let recorded_membership = match current.provenance {
                        Provenance::OrgGrant(membership) => Some(membership),
                        Provenance::Local(_) => None,
                    };
                    // Conflict detection applies only once a DOWNGRADE is recorded
                    // at this epoch. A Member baseline is a grant, not a
                    // revocation, so it carries no push reason to conflict with:
                    // an equal-epoch push against a grant is the ordinary
                    // idempotent resync-clear (a downgrade needs a newer epoch to
                    // take effect). Two equal-epoch pushes with differing reasons,
                    // however, are producer/conflict evidence and keep the stronger
                    // remediation.
                    let recorded_downgrade =
                        recorded_membership.filter(|membership| membership.severity_rank() > 0);
                    let upgrade = recorded_downgrade.is_some_and(|recorded| {
                        pushed_membership.severity_rank() > recorded.severity_rank()
                    });
                    if !upgrade {
                        if let Some(recorded) = recorded_downgrade {
                            if recorded != pushed_membership {
                                log::warn!(
                                    "equal-epoch push for {} carries {pushed_membership:?} but the recorded remediation {recorded:?} is at least as strong; keeping the stronger remediation",
                                    pubkey.fingerprint(),
                                );
                            }
                        }
                        let local = pubkey == self.shared.keypair.public();
                        let entry = match self
                            .shared
                            .store
                            .roster_clear_resync_required(pubkey, claims.new_epoch)
                        {
                            Ok(Some(entry)) => entry,
                            Ok(None) if local => (*current).clone(),
                            Ok(None) => return EpochPushDisposition::Refused,
                            Err(error) if local => {
                                log::warn!(
                                    "could not durably clear local roster resync mark for {}; reconciling the equal-epoch authority from the retained row: {error}",
                                    pubkey.fingerprint()
                                );
                                (*current).clone()
                            }
                            Err(error) => {
                                log::error!(
                                    "could not durably clear roster resync mark for {}: {error}",
                                    pubkey.fingerprint()
                                );
                                return EpochPushDisposition::Refused;
                            }
                        };
                        self.reconcile_refreshed_roster_entry(pubkey, entry).await;
                        self.shared.roster.mark_fresh(pubkey, freshness_generation);
                        return EpochPushDisposition::Idempotent;
                    }
                    log::warn!(
                        "equal-epoch push for {} upgrades the recorded remediation {recorded_downgrade:?} to the stronger {pushed_membership:?}; applying the stronger severity",
                        pubkey.fingerprint(),
                    );
                    // Fall through to the write path so the stronger remediation is
                    // durably applied at the unchanged epoch. No reason mints a
                    // device tombstone here; remediation lands on the membership.
                }
            }
        }

        // Severity is the maximum of the pushed remediation and the current durable
        // org membership: epoch governs freshness only, while remediation strength
        // only ever ratchets upward. Only an org-grant entry carries a membership to
        // preserve; a Local entry returned above and is never fed into this maximum.
        let membership = match current.as_ref().and_then(|entry| match entry.provenance {
            Provenance::OrgGrant(membership) => Some(membership),
            Provenance::Local(_) => None,
        }) {
            Some(recorded) if recorded.severity_rank() > pushed_membership.severity_rank() => {
                recorded
            }
            _ => pushed_membership,
        };
        let entry = RosterEntry {
            provenance: Provenance::OrgGrant(membership),
            roster_version: current.as_ref().map_or(0, |entry| entry.roster_version),
            device_epoch: current.as_ref().map_or(0, |entry| entry.device_epoch),
            org: Some(claims.org.clone()),
            account: Some(claims.account.clone()),
            membership_epoch: Some(claims.new_epoch),
            grant_ref: Some(format!("epoch-push:{}", claims.new_epoch)),
            session_assertion_anchor_ms: current
                .as_ref()
                .and_then(|entry| entry.session_assertion_anchor_ms),
            reenrollment_enrollment_id: current
                .as_ref()
                .and_then(|entry| entry.reenrollment_enrollment_id.clone()),
            resync_required: false,
        };
        if pubkey == self.shared.keypair.public()
            && !self.latch_local_membership(
                entry.clone(),
                claims.reason == EpochPushReason::Compromised,
            )
        {
            return EpochPushDisposition::Refused;
        }
        if !self
            .apply_roster_change_with_freshness(pubkey, entry, Some(freshness_generation))
            .await
        {
            return EpochPushDisposition::Refused;
        }

        // NO EPOCH PUSH REASON MINTS A DEVICE-GLOBAL TOMBSTONE. The remediation
        // is the hard fence latched above, and nothing here reaches the device
        // key.
        //
        // HONEST SCOPE, because the obvious reading of "org-scoped" is not true
        // yet: `latch_local_membership` feeds the SINGLE monotone
        // `LocalMembershipAuthority::hard_fenced` flag, which is process-global
        // and published to every peer. `RosterEntry` carries `org`, but the
        // admission gate does not read it. So one org's `compromised` still
        // fences this node's sessions with EVERY peer, including peers belonging
        // to other orgs and to the owning account -- and because the flag is
        // monotone with no clear path, THAT FENCE IS NOT RECOVERABLE TODAY.
        //
        // This is therefore an INTERIM state: the permanent device-global brick
        // is gone, the cross-org membership fence remains. Per-org fencing and an
        // explicit recovery path are still to come. Do not describe this as
        // recoverable until they land.
        //
        // This previously minted a permanent, unsupersedable device tombstone
        // here -- a device-global effect from an ORG-authored reason. The account
        // service's compromise endpoint (`handleOrgCompromise` in
        // cortexkit-account, workers/account/src/org-api.ts) gates only on the
        // caller being an admin of the ORG named in the path, and takes the
        // target account from the request body, with no target-side authority or
        // consent. So any active admin of an org could mint `compromised` for an
        // arbitrary member, and mapping that to a permanent device tombstone made
        // an org role sufficient to brick a member's daemon for every OTHER org
        // and for its own owner. The stale comment at that producer site still
        // claims FED hard-fences member devices; the ratified boundary says
        // otherwise, and this is the consumer half of that correction.
        //
        // DEVICE-GLOBAL REVOCATION IS NOT WEAKENED, because it never lived here.
        // It belongs to the owning account's device lifecycle -- `/v1/device/
        // revoke` -> a worker-signed tombstone -> `rdv_control.rs`'s mint site,
        // which propagates the worker's supersession generation verbatim and is
        // untouched by this change. That path remains the only route to a device
        // tombstone, and it is authorized by the account that owns the device.
        EpochPushDisposition::Applied
    }

    /// Admit a fresh organization-grant membership projection. Dissolution is retained
    /// as a fence: an equal or older epoch can never resurrect Member.
    ///
    /// THE AUTHORITY DOMAIN IS CHECKED BEFORE ANY EPOCH COMPARISON, and the order
    /// is the point. Previously the same-`{org, account}` constraint lived only on
    /// the equal-epoch branch, while the STRICTLY-NEWER branch -- the only one that
    /// can promote to `Member`, and so the only one that can clear a fence -- fell
    /// through with no org or account comparison at all. A peer fenced by org A at
    /// epoch 5 was therefore restored by a grant from org B at epoch 6: one org
    /// clearing another org's fence.
    ///
    /// It read as guarded because the branch immediately above it DOES check org
    /// and account, so the unguarded branch looked covered by the same block. And
    /// nothing could fail on it: this function has no production caller, so the
    /// hole was unreachable and invisible at once.
    ///
    /// Nothing signed can promote a peer back to `Member` today: no inbound
    /// message carries a positive membership assertion, only downgrades. The
    /// guard is in place ahead of that message existing, so that connecting it
    /// cannot open a window where one org clears another org's fence.
    pub async fn ingest_org_grant(
        &self,
        pubkey: PublicKey,
        org: String,
        account: String,
        membership_epoch: u64,
        grant_ref: String,
        anchor_ms: u64,
    ) -> EpochPushDisposition {
        let freshness_generation = self.shared.roster.reconnect_generation();
        let current = self
            .shared
            .roster
            .entry(pubkey)
            .or_else(|| self.shared.store.roster_entry(pubkey).ok().flatten());
        if let Some(current) = &current {
            // An org grant may never overwrite LOCAL trust, at any epoch, present
            // or absent. The two provenances are different authorities rather than
            // different strengths, and an epoch comparison between them is
            // meaningless -- a local entry carries no membership epoch at all, so
            // the old code skipped every branch below and fell into the
            // unconditional Member mint.
            //
            // MEASURED SHADOWING: neutering this arm alone does NOT turn the test
            // red, because a local entry also has `org: None` / `account: None`
            // and is refused by the domain check immediately below. Both are kept
            // -- this one states the authority rule directly rather than relying
            // on local entries happening to carry no org, which is a property of
            // today's construction rather than of the rule.
            if matches!(current.provenance, Provenance::Local(_)) {
                return EpochPushDisposition::Refused;
            }
            // Within OrgGrant, the recorded authority domain must match EXACTLY
            // before any epoch is considered. Absent recorded org/account fails
            // closed: an entry that cannot name its authority cannot have that
            // authority matched against.
            if current.org.as_deref() != Some(org.as_str())
                || current.account.as_deref() != Some(account.as_str())
            {
                return EpochPushDisposition::Refused;
            }
            if let Some(recorded) = current.membership_epoch {
                if membership_epoch < recorded {
                    return EpochPushDisposition::Refused;
                }
                if membership_epoch == recorded {
                    // org/account are already matched above for every branch. At
                    // an unchanged epoch the grant_ref must ALSO be identical:
                    // equal-epoch is a refresh of the same grant, not a
                    // supersession, so a differing ref at the same epoch is a
                    // producer conflict rather than newer authority.
                    if !matches!(
                        current.provenance,
                        Provenance::OrgGrant(OrgMembership::Member)
                    ) || current.grant_ref.as_deref() != Some(grant_ref.as_str())
                    {
                        return EpochPushDisposition::Refused;
                    }
                    let entry = match self
                        .shared
                        .store
                        .roster_clear_resync_required(pubkey, membership_epoch)
                    {
                        Ok(Some(entry)) => entry,
                        Ok(None) => return EpochPushDisposition::Refused,
                        Err(error) => {
                            log::error!(
                                "could not durably refresh org grant for {}: {error}",
                                pubkey.fingerprint()
                            );
                            return EpochPushDisposition::Refused;
                        }
                    };
                    self.reconcile_refreshed_roster_entry(pubkey, entry).await;
                    self.shared.roster.mark_fresh(pubkey, freshness_generation);
                    return EpochPushDisposition::Idempotent;
                }
            }
        }
        let entry = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: current.as_ref().map_or(0, |entry| entry.roster_version),
            device_epoch: current.as_ref().map_or(0, |entry| entry.device_epoch),
            org: Some(org),
            account: Some(account),
            membership_epoch: Some(membership_epoch),
            grant_ref: Some(grant_ref),
            session_assertion_anchor_ms: Some(anchor_ms),
            reenrollment_enrollment_id: current
                .as_ref()
                .and_then(|entry| entry.reenrollment_enrollment_id.clone()),
            resync_required: false,
        };
        if self
            .apply_roster_change_with_freshness(pubkey, entry, Some(freshness_generation))
            .await
        {
            EpochPushDisposition::Applied
        } else {
            EpochPushDisposition::Refused
        }
    }

    /// Store hook used by every fed-observed successful assertion refresh.
    pub async fn record_assertion_refresh(&self, pubkey: PublicKey, anchor_ms: u64) -> bool {
        let freshness_generation = self.shared.roster.reconnect_generation();
        let Ok(Some(entry)) = self
            .shared
            .store
            .roster_record_assertion_refresh(pubkey, anchor_ms)
        else {
            return false;
        };
        self.shared.roster.publish(pubkey, entry.clone());
        self.shared.roster.mark_fresh(pubkey, freshness_generation);
        if let Some(peer) = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&pubkey)
        {
            peer.admission.publish_roster_entry(entry);
            self.router.confirm_roster_grant(pubkey);
        }
        true
    }

    /// Install the account-wide new-session backstop before a control reconnect
    /// performs any network handshaking.
    pub(crate) fn begin_control_reconnect(&self) -> u64 {
        self.shared.roster.begin_reconnect()
    }

    /// Durably mark every org authority closed for one reconnect generation.
    /// The generation overlay remains closed after success until verified freshness.
    pub async fn mark_org_resync_required(&self, generation: u64) -> Result<(), StoreError> {
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "org resync mark belongs to a superseded reconnect".to_string(),
            ));
        }
        let entries = self.shared.store.roster_mark_resync_required()?;
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "org resync mark completed for a superseded reconnect".to_string(),
            ));
        }
        for (pubkey, entry) in entries {
            self.reconcile_refreshed_roster_entry(pubkey, entry).await;
        }
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "org resync publication belongs to a superseded reconnect".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn confirm_bundle_freshness(&self, generation: u64) -> Result<(), StoreError> {
        let entries = self.shared.store.roster_confirm_bundle_freshness()?;
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "bundle freshness belongs to a superseded reconnect".to_string(),
            ));
        }
        for (pubkey, entry) in entries {
            self.reconcile_refreshed_roster_entry(pubkey, entry).await;
            self.shared.roster.mark_fresh(pubkey, generation);
        }
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "bundle freshness publication belongs to a superseded reconnect".to_string(),
            ));
        }
        Ok(())
    }

    fn publish_grace_refusal_latch(&self, pubkey: PublicKey, entry: &RosterEntry) {
        self.shared.roster.publish(pubkey, entry.clone());
        self.router.publish_roster_refusal(pubkey);
        let target = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&pubkey)
            .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
        if let Some((admission, control)) = target {
            admission.publish_roster_downgrade(entry.clone());
            control.try_send(PeerControl::RosterChanged(entry.clone()));
        }
    }

    async fn reconcile_grace_cas_outcome(
        &self,
        pubkey: PublicKey,
        outcome: RosterCasCommit,
    ) -> bool {
        match outcome {
            RosterCasCommit::Applied { entry, .. } => {
                self.publish_durable_roster_entry(pubkey, entry).await;
                reconcile_tombstone_inner(&self.shared.store, &self.peers, &self.router, pubkey);
                true
            }
            RosterCasCommit::Superseded {
                current: Some(winner),
            } => {
                self.reconcile_refreshed_roster_entry(pubkey, winner).await;
                reconcile_tombstone_inner(&self.shared.store, &self.peers, &self.router, pubkey);
                false
            }
            RosterCasCommit::Superseded { current: None } => {
                log::error!(
                    "assertion grace CAS for {} lost to a deleted roster row; refusal remains latched",
                    pubkey.fingerprint()
                );
                false
            }
        }
    }

    fn spawn_grace_cas_retry(
        &self,
        pubkey: PublicKey,
        suspended: RosterEntry,
        expected_predecessor: RosterEntry,
    ) {
        let initial = GraceRetryRequest {
            suspended,
            expected_predecessor,
        };
        if !self.router.enqueue_grace_retry(pubkey, initial.clone()) {
            return;
        }
        #[cfg(test)]
        self.router
            .inner
            .grace_retry_spawns
            .fetch_add(1, Ordering::SeqCst);
        let runtime = self.clone();
        tokio::spawn(async move {
            let mut request = initial;
            loop {
                let mut backoff = TOMBSTONE_RETRY_INITIAL;
                let outcome = loop {
                    tokio::select! {
                        () = sleep(backoff) => {}
                        () = runtime.shared.shutdown.cancelled() => {
                            runtime.router.finish_grace_retry(pubkey);
                            return;
                        }
                    }
                    match runtime.shared.store.roster_commit_if_current_with_exposure(
                        pubkey,
                        request.suspended.clone(),
                        Some(&request.expected_predecessor),
                    ) {
                        Ok(outcome) => break outcome,
                        Err(error) => {
                            log::error!(
                                "assertion grace CAS retry for {} failed: {error}",
                                pubkey.fingerprint()
                            );
                            backoff = (backoff * 2).min(TOMBSTONE_RETRY_CAP);
                        }
                    }
                };
                runtime.reconcile_grace_cas_outcome(pubkey, outcome).await;
                let Some(next) = runtime.router.next_grace_retry(pubkey, &request) else {
                    return;
                };
                request = next;
            }
        });
    }

    async fn apply_grace_suspension(&self, pubkey: PublicKey, predecessor: RosterEntry) -> bool {
        let mut suspended = predecessor.clone();
        suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
        let Some(next_version) = predecessor.roster_version.checked_add(1) else {
            self.publish_grace_refusal_latch(pubkey, &suspended);
            log::error!(
                "assertion grace suspension for {} exhausted roster_version; refusal remains latched",
                pubkey.fingerprint()
            );
            return false;
        };
        suspended.roster_version = next_version;

        // The expiry downgrade closes every in-memory admission surface before
        // durable I/O. A failed write or lost CAS therefore cannot leave an
        // expired member authorized while the result is reconciled.
        self.publish_grace_refusal_latch(pubkey, &suspended);
        match self.shared.store.roster_commit_if_current_with_exposure(
            pubkey,
            suspended.clone(),
            Some(&predecessor),
        ) {
            Ok(outcome) => self.reconcile_grace_cas_outcome(pubkey, outcome).await,
            Err(error) => {
                log::error!(
                    "assertion grace CAS for {} failed; refusal remains latched: {error}",
                    pubkey.fingerprint()
                );
                self.spawn_grace_cas_retry(pubkey, suspended, predecessor);
                false
            }
        }
    }

    /// Sweep roster entries whose assertion grace has expired. Each downgrade
    /// first publishes a fail-closed in-memory latch, then commits only while the
    /// complete observed Member row is still the durable predecessor.
    pub async fn sweep_assertion_grace(&self, now_ms: u64) {
        let Ok(expired) = self.shared.store.roster_grace_expired(now_ms) else {
            log::error!("assertion grace sweep could not read roster");
            return;
        };
        for (pubkey, current) in expired {
            if !matches!(
                current.provenance,
                Provenance::OrgGrant(OrgMembership::Member)
            ) {
                continue;
            }
            #[cfg(test)]
            self.wait_before_grace_cas().await;
            let _ = self.apply_grace_suspension(pubkey, current).await;
        }
    }

    pub fn spawn_assertion_grace_sweeper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    () = runtime.shared.shutdown.cancelled() => return,
                    _ = tick.tick() => runtime.sweep_assertion_grace(unix_now_ms()).await,
                }
            }
        })
    }

    async fn retry_indeterminate_exposures(&self) -> usize {
        let targets = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|(_, peer)| peer.admission.exposure_indeterminate())
            .map(|(pubkey, peer)| (*pubkey, Arc::clone(&peer.admission)))
            .collect::<Vec<_>>();
        let mut unresolved = 0;
        for (pubkey, admission) in targets {
            if let Err(error) = admission.recover_indeterminate_exposure().await {
                unresolved += 1;
                log::error!(
                    "durable exposure for {} remains unreadable; federation exposure stays denied: {error}",
                    pubkey.fingerprint()
                );
            } else if admission.exposure_indeterminate() {
                unresolved += 1;
            }
        }
        unresolved
    }

    pub fn spawn_exposure_recovery(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = EXPOSURE_RECOVERY_RETRY_INITIAL;
            loop {
                if runtime.shared.shutdown.is_cancelled() {
                    return;
                }
                let unresolved = runtime.retry_indeterminate_exposures().await;
                let delay = if unresolved == 0 {
                    backoff = EXPOSURE_RECOVERY_RETRY_INITIAL;
                    EXPOSURE_RECOVERY_IDLE_POLL
                } else {
                    let delay = backoff.mul_f64(0.8 + rand_f64() * 0.4);
                    backoff = (backoff * 2).min(EXPOSURE_RECOVERY_RETRY_CAP);
                    delay
                };
                tokio::select! {
                    () = runtime.shared.shutdown.cancelled() => return,
                    () = sleep(delay) => {}
                }
            }
        })
    }

    /// Poll all durable roster state for CLI writes while the WAN is quiet.
    /// Connect offers use a separate primary-key lookup for their sender.
    pub fn spawn_roster_poller(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(DEFAULT_KEEPALIVE_MS));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = runtime.shared.shutdown.cancelled() => return,
                    _ = tick.tick() => runtime.refresh_roster_from_store().await,
                }
            }
        })
    }

    async fn publish_durable_roster_entry(&self, pubkey: PublicKey, entry: RosterEntry) {
        self.shared.roster.publish(pubkey, entry.clone());
        if pubkey == self.shared.keypair.public() {
            let was_denied = !self.shared.local_membership.allows_new();
            let _ = self.shared.local_membership.publish_entry(entry);
            if was_denied && !self.shared.local_membership.allows_new() {
                self.publish_local_membership_to_peers(
                    self.shared.local_membership.gate().hard_fenced,
                );
            }
            return;
        }
        let target = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
        if entry.effective_verified() {
            self.router.confirm_roster_grant(pubkey);
            if let Some((admission, control)) = target {
                admission.publish_roster_entry(entry.clone());
                control.try_send(PeerControl::RosterChanged(entry.clone()));
            }
        } else {
            self.router.publish_roster_refusal(pubkey);
            if let Some((admission, control)) = target {
                admission.publish_roster_downgrade(entry.clone());
                control.try_send(PeerControl::RosterChanged(entry.clone()));
            }
        }
        self.reconcile_exposure_for_roster(pubkey, &entry).await;
    }

    async fn reconcile_refreshed_roster_entry(&self, pubkey: PublicKey, entry: RosterEntry) {
        if pubkey == self.shared.keypair.public() {
            let current = self.shared.local_membership.snapshot().entry;
            if current
                .as_ref()
                .is_some_and(|current| current.roster_version > entry.roster_version)
            {
                return;
            }
            // Equal-version durable rows still reconcile the separate local
            // authority; this is the idempotent epoch-push/startup path.
            self.publish_durable_roster_entry(pubkey, entry).await;
            return;
        }
        let current = self.shared.roster.entry(pubkey);
        if current.as_ref().is_some_and(|current| {
            current.roster_version > entry.roster_version || current == &entry
        }) {
            return;
        }
        // Equal versions normally represent the same commit. A grace CAS can
        // instead leave an equal-version speculative Suspended latch; the exact
        // durable winner must replace it on every admission surface.
        self.publish_durable_roster_entry(pubkey, entry).await;
    }

    /// Re-read one CLI-written roster row before deciding a sender's offer.
    pub(crate) async fn refresh_roster_entry_from_store(&self, pubkey: PublicKey) {
        match self.shared.store.roster_entry(pubkey) {
            Ok(Some(entry)) => self.reconcile_refreshed_roster_entry(pubkey, entry).await,
            Ok(None) => {}
            Err(error) => {
                log::warn!(
                    "roster refresh failed for peer {}: {error}; retaining current fail-closed authority",
                    pubkey.fingerprint()
                );
            }
        }
    }

    /// Re-read all CLI-written roster rows for the periodic quiet-WAN fallback.
    pub async fn refresh_roster_from_store(&self) {
        let Ok(entries) = self.shared.store.roster_entries() else {
            log::warn!("roster refresh failed; retaining current fail-closed authority");
            return;
        };
        for (pubkey, entry) in entries {
            self.reconcile_refreshed_roster_entry(pubkey, entry).await;
        }
    }

    pub async fn apply_tombstone(&self, record: &LocalTombstoneRecord) -> bool {
        let Ok(pubkey) = PublicKey::from_hex(&record.x25519_pubkey_hex) else {
            return false;
        };
        if pubkey != self.shared.keypair.public() {
            return apply_tombstone_inner(
                &self.shared.store,
                &self.peers,
                &self.router,
                &self.shared.shutdown,
                record,
            )
            .await;
        }

        let entry = self
            .shared
            .local_membership
            .snapshot()
            .entry
            .unwrap_or_else(|| RosterEntry::local(LocalTrust::Pending, 0));
        if self
            .shared
            .local_membership
            .latch_downgrade(entry, true)
            .is_none()
        {
            return false;
        }
        self.publish_local_membership_to_peers(true);
        match self.shared.store.rdv_append_tombstone(record) {
            Ok(()) => {
                // The loudest event this daemon can experience, and until now the
                // only silent one on this path: the failure arm below logs, while
                // SUCCESS said nothing. A self-tombstone hard-fences local
                // membership monotonically (`hard_fenced |= ...`), is durable, and
                // is replayed on every boot, so the node stops admitting sessions
                // permanently. No code path clears it -- recovery is re-enrolling a
                // fresh device key, which is correct for a key reported
                // compromised but is not something an operator can guess from
                // silence. Peers simply stop connecting, which reads as a network
                // fault from both ends.
                log::error!(
                    "LOCAL DEVICE KEY {} TOMBSTONED (enrollment {}): this daemon will refuse all \
                     federation sessions from now on, including after restart. Nothing clears a \
                     self-tombstone. Recovery is a NEW device key: `ck callosum keygen` to a fresh \
                     path, `ck callosum enroll --key <that path>`, then point device_key_path at \
                     it. Re-enrolling the same key file will not help -- enroll loads the existing \
                     key rather than minting one.",
                    pubkey.fingerprint(),
                    record.enrollment_id
                );
                true
            }
            Err(error) => {
                log::error!(
                    "could not persist local rendezvous tombstone for {}; refusal remains active: {error}",
                    pubkey.fingerprint()
                );
                // The shared local authority remains hard-fenced while the
                // existing durable retry worker retries the append. No remote
                // PeerAdmission or remote transport tombstone is published.
                spawn_tombstone_retry(
                    Arc::clone(&self.shared.store),
                    Arc::clone(&self.peers),
                    self.router.clone(),
                    self.shared.shutdown.clone(),
                    pubkey,
                    record.clone(),
                );
                false
            }
        }
    }
}

/// Reconcile the synchronous tombstone latch against durable lineage without
/// holding the authority lock over store I/O. A latch is cleared only after the
/// durable predicate is false and every pending publication is at or below the
/// durable supersession watermark.
fn reconcile_tombstone_inner(
    store: &FedStore,
    peers: &Arc<StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>>,
    router: &AcceptRouter,
    pubkey: PublicKey,
) {
    let durable_tombstoned = match store.rdv_is_tombstoned(pubkey) {
        Ok(value) => value,
        Err(error) => {
            log::error!(
                "tombstone reconciliation lookup for {} failed: {error}; refusal remains active",
                pubkey.fingerprint()
            );
            if let Some(peer) = peers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&pubkey)
            {
                peer.admission.publish_tombstone();
            }
            return;
        }
    };
    if durable_tombstoned {
        return;
    }
    let watermark = match store.rdv_supersession_for(pubkey) {
        Ok(state) => state.map(|state| state.superseded_through_generation),
        Err(error) => {
            log::error!(
                "tombstone reconciliation watermark lookup for {} failed: {error}; refusal remains active",
                pubkey.fingerprint()
            );
            return;
        }
    };
    let target = peers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&pubkey)
        .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
    let Some((admission, control)) = target else {
        return;
    };
    let roster = match store.roster_entry(pubkey) {
        Ok(roster) => roster,
        Err(error) => {
            log::error!(
                "tombstone reconciliation roster lookup for {} failed: {error}; refusal remains active",
                pubkey.fingerprint()
            );
            return;
        }
    };
    if let Some(entry) = roster {
        if entry.effective_verified() {
            // An untombstone must never resurrect a durable Verified row. The
            // authoritative re-enrollment path must downgrade it first.
            return;
        }
        if admission.effective_verified() {
            admission.publish_roster_downgrade(entry.clone());
            router.publish_roster_refusal(pubkey);
        }
    } else if admission.effective_verified() {
        // Missing roster authority is fail-closed even if a test-only or stale
        // in-memory projection says Verified.
        return;
    }
    if !router.reconcile_tombstone_and_admission(pubkey, watermark, &admission) {
        return;
    }
    control.try_send(PeerControl::TombstoneCleared);
}

async fn apply_tombstone_inner(
    store: &Arc<FedStore>,
    peers: &Arc<StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>>,
    router: &AcceptRouter,
    shutdown: &CancellationToken,
    record: &LocalTombstoneRecord,
) -> bool {
    let Ok(pubkey) = PublicKey::from_hex(&record.x25519_pubkey_hex) else {
        log::warn!(
            "rendezvous tombstone with invalid X25519 key ignored: {}",
            record.x25519_pubkey_hex
        );
        return false;
    };
    // Refusal is published synchronously before storage I/O. A failed append
    // therefore leaves both accepted and future peer authorities fail-closed.
    let supersession_generation = record
        .supersession_generation
        .as_ref()
        .and_then(|generation| generation.parse_u64().ok());
    let target = peers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&pubkey)
        .map(|entry| (Arc::clone(&entry.admission), entry.control.clone()));
    if let Some((admission, _)) = target.as_ref() {
        // Publish directly so startup-buffered calls are revoked even if the
        // best-effort control wake is dropped. The per-peer tombstone gate
        // linearizes this publication with compare-and-clear reconciliation.
        router.publish_tombstone_and_admission(
            pubkey,
            supersession_generation,
            &record.enrollment_id,
            admission,
        );
    } else {
        router.publish_tombstone(pubkey, supersession_generation, &record.enrollment_id);
    }

    let durable = match store.rdv_append_tombstone(record) {
        Ok(()) => {
            router.confirm_tombstone_durable(
                pubkey,
                supersession_generation,
                &record.enrollment_id,
            );
            reconcile_tombstone_inner(store, peers, router, pubkey);
            true
        }
        Err(error) => {
            log::error!(
                "could not persist rendezvous tombstone for {}: {error}; refusal remains active and durable retry is armed",
                pubkey.fingerprint()
            );
            spawn_tombstone_retry(
                Arc::clone(store),
                Arc::clone(peers),
                router.clone(),
                shutdown.clone(),
                pubkey,
                record.clone(),
            );
            false
        }
    };

    if let Some((_, control)) = target {
        // This wake is best-effort because the durability disposition and peer
        // refusal are already established before control-channel delivery.
        control.try_send(PeerControl::Tombstone);
    }
    durable
}

fn spawn_tombstone_retry(
    store: Arc<FedStore>,
    peers: Arc<StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>>,
    router: AcceptRouter,
    shutdown: CancellationToken,
    pubkey: PublicKey,
    record: LocalTombstoneRecord,
) {
    if !router.enqueue_tombstone_retry(pubkey, record.clone()) {
        return;
    }
    tokio::spawn(async move {
        let mut current = record;
        let mut backoff = TOMBSTONE_RETRY_INITIAL;
        loop {
            tokio::select! {
                () = sleep(backoff) => {}
                () = shutdown.cancelled() => {
                    router.finish_tombstone_retry(pubkey);
                    return;
                }
            }
            match store.rdv_append_tombstone(&current) {
                Ok(()) => {
                    let supersession_generation = current
                        .supersession_generation
                        .as_ref()
                        .and_then(|generation| generation.parse_u64().ok());
                    router.confirm_tombstone_durable(
                        pubkey,
                        supersession_generation,
                        &current.enrollment_id,
                    );
                    reconcile_tombstone_inner(&store, &peers, &router, pubkey);
                    if let Some(peer) = peers
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .get(&pubkey)
                    {
                        peer.control.try_send(PeerControl::Tombstone);
                    }
                    log::info!(
                        "rendezvous tombstone retry persisted {} generation {}",
                        pubkey.fingerprint(),
                        current.generation.as_str()
                    );
                    let Some(next) = router.next_tombstone_retry(pubkey, &current) else {
                        return;
                    };
                    current = next;
                    backoff = TOMBSTONE_RETRY_INITIAL;
                }
                Err(error) => {
                    log::error!(
                        "rendezvous tombstone retry for {} failed: {error}; retrying in {:?}",
                        pubkey.fingerprint(),
                        (backoff * 2).min(TOMBSTONE_RETRY_CAP)
                    );
                    backoff = (backoff * 2).min(TOMBSTONE_RETRY_CAP);
                }
            }
        }
    });
}

/// Build one runtime per profile peer plus the accept router.
pub fn build_runtimes(shared: Arc<Shared>) -> (Vec<PeerRuntime>, AcceptRouter) {
    let (runtimes, router, _) = build_runtimes_with_control(shared);
    (runtimes, router)
}

pub fn build_runtimes_with_control(
    shared: Arc<Shared>,
) -> (Vec<PeerRuntime>, AcceptRouter, Arc<RendezvousRuntime>) {
    let router = AcceptRouter::new_with_roster(
        Arc::clone(&shared.store),
        Arc::clone(&shared.roster),
        Some(Arc::clone(&shared.local_membership)),
    );
    let control = Arc::new(RendezvousRuntime::new(Arc::clone(&shared), router.clone()));
    let mut runtimes = Vec::new();
    for peer in &shared.profile.peers {
        runtimes
            .push(control.add_peer_runtime(clone_profile_peer(peer), PeerOrigin::StaticProfile));
    }
    (runtimes, router, control)
}

fn clone_profile_peer(peer: &Peer) -> Peer {
    Peer {
        name: peer.name.clone(),
        public_key: peer.public_key,
        address: peer.address.clone(),
        expose: peer.expose.clone(),
        bind_identity: peer.bind_identity.clone(),
        max_body_bytes: peer.max_body_bytes,
        max_in_flight: peer.max_in_flight,
        keepalive_interval_ms: peer.keepalive_interval_ms,
        default_deadline_ms: peer.default_deadline_ms,
        ledger_retention_grace_ms: peer.ledger_retention_grace_ms,
        max_ledger_rows_per_peer: peer.max_ledger_rows_per_peer,
        max_ledger_bytes_per_peer: peer.max_ledger_bytes_per_peer,
        ledger_dispatch_max_ms: peer.ledger_dispatch_max_ms,
        reconnect_grace_ms: peer.reconnect_grace_ms,
    }
}

fn synthetic_peer_from_registry(shared: &Shared, pubkey: PublicKey, row: &RegistryRow) -> Peer {
    let bind_identity = shared
        .profile
        .peers
        .first()
        .map(|peer| peer.bind_identity.clone())
        .unwrap_or_else(default_synthetic_bind_identity);
    Peer {
        name: if row.name.is_empty() {
            format!("rdv-{}", pubkey.fingerprint())
        } else {
            format!("rdv-{}", row.name)
        },
        public_key: pubkey,
        address: None,
        expose: Vec::<ExposeEntry>::new(),
        bind_identity,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
        default_deadline_ms: DEFAULT_DEADLINE_MS,
        ledger_retention_grace_ms: DEFAULT_LEDGER_RETENTION_GRACE_MS,
        max_ledger_rows_per_peer: DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
        max_ledger_bytes_per_peer: DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
        ledger_dispatch_max_ms: DEFAULT_DEADLINE_MS.saturating_mul(2).min(7_200_000),
        reconnect_grace_ms: DEFAULT_RECONNECT_GRACE_MS,
    }
}

fn default_synthetic_bind_identity() -> BindIdentityConfig {
    BindIdentityConfig {
        project_root: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        harness: "fed".to_string(),
        session: "fed-rendezvous-synthetic".to_string(),
    }
}

/// The WAN listener: accept → handshake (pinned keys) → route to peer.
///
/// Handshake failures close silently (I2). Each accept handshakes in its own
/// task so a slow-loris handshake cannot block the accept loop; the global
/// half-open cap bounds concurrent tasks.
pub async fn run_listener(
    listener: TcpListener,
    keypair: Arc<DeviceKeypair>,
    pinned: Vec<PublicKey>,
    router: Arc<AcceptRouter>,
    shutdown: CancellationToken,
) {
    let half_open = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            () = shutdown.cancelled() => return,
        };
        let Ok((stream, _addr)) = accepted else {
            continue;
        };
        // Interactive data plane: never trade latency for coalescing.
        let _ = stream.set_nodelay(true);
        let Ok(permit) = Arc::clone(&half_open).try_acquire_owned() else {
            // Over the half-open cap: close immediately (§3.4).
            continue;
        };
        let keypair = Arc::clone(&keypair);
        let static_pins = pinned.clone();
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = stream;
            let mut all_pins = static_pins;
            for key in router.pinned_keys() {
                if !all_pins.contains(&key) {
                    all_pins.push(key);
                }
            }
            let result =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, respond(&mut stream, &keypair, &all_pins))
                    .await;
            // Timeout or refusal: the connection drops silently (I2).
            if let Ok(Ok(session)) = result {
                router.route(stream, session);
            }
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateSource {
    StaticProfile,
    PersistedDiscovery,
    LiveOffer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectCandidateKind {
    StaticProfile,
    Rendezvous(CandidateKind),
}

#[derive(Debug, Clone)]
struct DirectCandidate {
    source: CandidateSource,
    kind: DirectCandidateKind,
    provenance: Option<CandidateProvenance>,
    addr: Option<String>,
}

#[derive(Debug, Clone)]
struct LiveOffer {
    candidate: Candidate,
    /// Live-offer freshness is measured from local receipt; replacement offers
    /// get a new anchor, but refreshing the dial plan never re-stamps it.
    received_at_ms: u64,
}

#[derive(Debug, Default)]
struct CandidateSet {
    direct: Vec<DirectCandidate>,
}

impl CandidateSet {
    fn refresh(shared: &Shared, peer: &Peer, live_offers: &[LiveOffer]) -> Self {
        Self::refresh_at(shared, peer, live_offers, unix_now_ms())
    }

    fn refresh_at(shared: &Shared, peer: &Peer, live_offers: &[LiveOffer], now_ms: u64) -> Self {
        let mut set = Self::default();
        if let Some(address) = &peer.address {
            set.direct.push(DirectCandidate {
                source: CandidateSource::StaticProfile,
                kind: DirectCandidateKind::StaticProfile,
                provenance: None,
                addr: Some(address.clone()),
            });
        }

        match shared.store.rdv_candidates_with_timing(peer.public_key) {
            Ok(candidates) => {
                for (candidate, received_at_ms) in candidates {
                    set.direct.extend(rendezvous_direct_candidates(
                        std::slice::from_ref(&candidate),
                        shared.roster.effective_verified(peer.public_key),
                        CandidateSource::PersistedDiscovery,
                        received_at_ms,
                        now_ms,
                    ));
                }
            }
            Err(e) => log::warn!(
                "could not load persisted rendezvous candidates for {}: {e}",
                peer.name
            ),
        }

        set.direct.extend(live_offers.iter().flat_map(|offer| {
            rendezvous_direct_candidates(
                std::slice::from_ref(&offer.candidate),
                shared.roster.effective_verified(peer.public_key),
                CandidateSource::LiveOffer,
                offer.received_at_ms,
                now_ms,
            )
        }));
        set
    }
}

/// Reachability-scoped dial permission (design v2.1 §5.4). A device may dial a
/// peer's discovered PUBLIC or LAN candidate regardless of pubkey order; only
/// relay establishment is reserved for the lower-pubkey (preferred) initiator,
/// because a relay pipe is a paid resource with exactly one opener. Static
/// profile addresses stay always-dialable (phase-2 behavior). The no-eviction
/// safety property on a simultaneous double-win is owned entirely by the
/// handshake-time single-session arbitration (`choose_session_winner`), so
/// dial-time self-restraint is unnecessary for correctness — the earlier
/// sole-initiator gate only forced NAT'd-lower + public-higher pairs onto the
/// relay path when a direct path was physically available.
fn dial_permitted(kind: DirectCandidateKind, may_initiate_relay: bool) -> bool {
    match kind {
        DirectCandidateKind::StaticProfile => true,
        DirectCandidateKind::Rendezvous(CandidateKind::Public | CandidateKind::Lan) => true,
        DirectCandidateKind::Rendezvous(CandidateKind::Relay) => may_initiate_relay,
    }
}

fn filter_dialable_candidates(
    set: &CandidateSet,
    may_initiate_relay: bool,
    winning_transport: Option<CandidateSource>,
) -> Vec<DirectCandidate> {
    let mut candidates = set
        .direct
        .iter()
        .filter(|candidate| dial_permitted(candidate.kind, may_initiate_relay))
        .cloned()
        .collect::<Vec<_>>();
    candidates.sort_by_key(|candidate| {
        let class_rank = match candidate.kind {
            DirectCandidateKind::StaticProfile => 0,
            DirectCandidateKind::Rendezvous(CandidateKind::Lan) => 1,
            DirectCandidateKind::Rendezvous(CandidateKind::Public) => 2,
            DirectCandidateKind::Rendezvous(CandidateKind::Relay) => 3,
        };
        let provenance_rank = match candidate.provenance {
            Some(CandidateProvenance::Observed) | None => 0,
            Some(CandidateProvenance::SelfReported) => 1,
        };
        let winner_rank =
            winning_transport.map_or(0, |preferred| u8::from(candidate.source != preferred));
        (class_rank, provenance_rank, winner_rank)
    });
    candidates
}

fn candidate_is_fresh(candidate: &Candidate, received_at_ms: u64, now_ms: u64) -> bool {
    let Ok(observed_at_ms) = candidate.observed_at_ms.as_str().parse::<u64>() else {
        return false;
    };
    let Ok(expires_at_ms) = candidate.expires_at_ms.as_str().parse::<u64>() else {
        return false;
    };
    let lifetime_ms = expires_at_ms.saturating_sub(observed_at_ms);
    now_ms.saturating_sub(received_at_ms) < lifetime_ms
}

fn rendezvous_direct_candidates(
    candidates: &[Candidate],
    peer_verified: bool,
    source: CandidateSource,
    received_at_ms: u64,
    now_ms: u64,
) -> Vec<DirectCandidate> {
    // Wire timestamps use server wall-clock time. The local receipt timestamp is
    // the persisted anchor; comparing elapsed wall time against the server's
    // expires_at-observed_at lifetime avoids trusting a skewed local clock.
    let fresh = candidates
        .iter()
        .filter(|candidate| candidate_is_fresh(candidate, received_at_ms, now_ms))
        .cloned()
        .collect::<Vec<_>>();
    let plan = DialPlan::new(
        &fresh,
        peer_verified,
        None,
        DIRECT_CANDIDATE_BUDGET.as_millis() as u64,
    );
    plan.attempts()
        .iter()
        .map(|attempt| DirectCandidate {
            source,
            kind: DirectCandidateKind::Rendezvous(attempt.kind),
            provenance: Some(attempt.provenance),
            addr: attempt.addr.map(|addr| addr.to_string()),
        })
        .collect()
}

struct RawConnection {
    stream: BoxedSessionStream,
    noise: NoiseSession,
    local_attempt_id: Option<String>,
    source: CandidateSource,
    carrier: CarrierKind,
}

enum DialAttempt {
    Connected(Box<RawConnection>),
    Retry,
    Backoff,
    Shutdown,
}

enum DialControlAction {
    ConnectRelay(Box<RelayGrantTicket>),
    Retry(PeerControl),
}

fn classify_dial_control(command: PeerControl) -> DialControlAction {
    match command {
        PeerControl::RelayGrant(ticket) => DialControlAction::ConnectRelay(ticket),
        command => DialControlAction::Retry(command),
    }
}

struct PreparedSession {
    stream: BoxedSessionStream,
    noise: NoiseSession,
    negotiated: NegotiatedSession,
    ours: HelloParams,
    candidate: SessionCandidate,
    source: CandidateSource,
    carrier: CarrierKind,
}

/// This struct owns the manager's live session task. Dropping it does not stop
/// the task because the `JoinHandle` is detached and `PeerLink` still keeps a
/// cloned `SessionHandle` after activation. So any code that activates a
/// session must store this value back in `ConnectionManager.active`; otherwise
/// the session keeps running without being closed.
struct ActivePeerSession {
    candidate: SessionCandidate,
    handle: SessionHandle,
    task: tokio::task::JoinHandle<CloseReason>,
    carrier: CarrierKind,
    negotiated: NegotiatedSession,
}

struct DormantPeerState {
    since: Instant,
    deadline: Instant,
    negotiated: NegotiatedSession,
    demand_gate: Arc<DormantDemandGate>,
}

enum DormantTransition {
    Remain(DormantPeerState),
    Promoted(ActivePeerSession),
    Cleared,
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivationRecovery {
    Background,
    SynchronousDormant,
    SynchronousReconnect,
}

impl ActivationRecovery {
    fn is_synchronous(self) -> bool {
        matches!(
            self,
            ActivationRecovery::SynchronousDormant | ActivationRecovery::SynchronousReconnect
        )
    }
}

enum ActiveEvent {
    SessionClosed(CloseReason),
    Accepted(BoxedSessionStream, NoiseSession),
    AcceptedClosed,
    Control(PeerControl),
    ControlClosed,
    Shutdown,
}

async fn wait_active_event(
    active: &mut ActivePeerSession,
    accepted_rx: &mut mpsc::Receiver<(BoxedSessionStream, NoiseSession)>,
    control_rx: &mut mpsc::Receiver<PeerControl>,
    shutdown: &CancellationToken,
) -> ActiveEvent {
    tokio::select! {
        joined = &mut active.task => {
            ActiveEvent::SessionClosed(joined.unwrap_or_else(|e| CloseReason::Transport {
                what: format!("session task failed: {e}"),
            }))
        }
        accepted = accepted_rx.recv(), if !accepted_rx.is_closed() => {
            match accepted {
                Some((stream, noise)) => ActiveEvent::Accepted(stream, noise),
                None => ActiveEvent::AcceptedClosed,
            }
        }
        command = control_rx.recv(), if !control_rx.is_closed() => {
            match command {
                Some(command) => ActiveEvent::Control(command),
                None => ActiveEvent::ControlClosed,
            }
        }
        () = shutdown.cancelled() => ActiveEvent::Shutdown,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionCloseClass {
    Partition,
    #[allow(dead_code)]
    Dormant,
    Graceful,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CarrierKind {
    Tcp,
    RelayWs,
}

impl CarrierKind {
    fn health_label(self) -> &'static str {
        match self {
            Self::Tcp => "direct",
            Self::RelayWs => "relay",
        }
    }
}

#[cfg(test)]
type OneShotTestHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
struct TestStageWait {
    entered: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

#[cfg(test)]
struct TestRelayGrantAttempt {
    entered: oneshot::Sender<()>,
    result: oneshot::Receiver<Option<RawConnection>>,
}

#[derive(Clone)]
struct PeerLinkHandle {
    state: Arc<StdMutex<PeerLinkState>>,
    changed: Arc<Notify>,
    #[cfg(test)]
    after_snapshot: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    install_count: Arc<std::sync::atomic::AtomicUsize>,
}

enum PeerLinkState {
    Down,
    Active(SessionHandle),
    Dormant(Arc<DormantDemandGate>),
}

struct DormantDemandGate {
    deadline: Instant,
    permits: Arc<Semaphore>,
    demand: Notify,
    #[cfg(test)]
    capacity: usize,
}

impl DormantDemandGate {
    fn new(deadline: Instant, capacity: usize) -> Self {
        Self {
            deadline,
            permits: Arc::new(Semaphore::new(capacity)),
            demand: Notify::new(),
            #[cfg(test)]
            capacity,
        }
    }

    async fn notified(&self) {
        self.demand.notified().await;
    }

    #[cfg(test)]
    fn parked_len(&self) -> usize {
        self.capacity
            .saturating_sub(self.permits.available_permits())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerLinkSendError {
    Closed,
    Busy,
}

impl PeerLinkHandle {
    fn new() -> Self {
        Self {
            state: Arc::new(StdMutex::new(PeerLinkState::Down)),
            changed: Arc::new(Notify::new()),
            #[cfg(test)]
            after_snapshot: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            install_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    fn with_session(handle: SessionHandle) -> Self {
        let link = Self::new();
        link.install(handle);
        link
    }

    #[cfg(test)]
    fn set_after_snapshot_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_after_snapshot_hook(&self) {
        let hook = self
            .after_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    fn install_count(&self) -> usize {
        self.install_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn install(&self, handle: SessionHandle) {
        #[cfg(test)]
        self.install_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *self.state.lock().expect("peer link session slot poisoned") =
            PeerLinkState::Active(handle);
        self.changed.notify_waiters();
    }

    fn clear(&self) {
        *self.state.lock().expect("peer link session slot poisoned") = PeerLinkState::Down;
        self.changed.notify_waiters();
    }

    fn enter_dormant(&self, deadline: Instant, queue_capacity: usize) -> Arc<DormantDemandGate> {
        let gate = Arc::new(DormantDemandGate::new(deadline, queue_capacity.max(1)));
        *self.state.lock().expect("peer link session slot poisoned") =
            PeerLinkState::Dormant(Arc::clone(&gate));
        self.changed.notify_waiters();
        gate
    }

    fn current(&self) -> Option<SessionHandle> {
        match &*self.state.lock().expect("peer link session slot poisoned") {
            PeerLinkState::Active(handle) => Some(handle.clone()),
            PeerLinkState::Down | PeerLinkState::Dormant(_) => None,
        }
    }

    fn notify_demand(&self) {
        if let PeerLinkState::Dormant(gate) =
            &*self.state.lock().expect("peer link session slot poisoned")
        {
            gate.demand.notify_one();
        }
    }

    async fn send(&self, frame: OutboundFrame) -> Result<(), SessionClosed> {
        self.send_with_deadline(frame, Duration::ZERO)
            .await
            .map_err(|_| SessionClosed)
    }

    async fn send_with_deadline(
        &self,
        frame: OutboundFrame,
        wait_budget: Duration,
    ) -> Result<(), PeerLinkSendError> {
        let wait_deadline = Instant::now() + wait_budget;
        let mut parked_permit = None;
        loop {
            // Register before observing state: notify_waiters does not retain a
            // permit for a waiter created after the state transition.
            let changed = Arc::clone(&self.changed);
            let notified = changed.notified();
            let snapshot = {
                let state = self.state.lock().expect("peer link session slot poisoned");
                match &*state {
                    PeerLinkState::Down => PeerLinkSnapshot::Down,
                    PeerLinkState::Active(handle) => PeerLinkSnapshot::Active(handle.clone()),
                    PeerLinkState::Dormant(gate) => PeerLinkSnapshot::Dormant(Arc::clone(gate)),
                }
            };
            #[cfg(test)]
            self.run_after_snapshot_hook();

            match snapshot {
                PeerLinkSnapshot::Active(handle) => {
                    return handle
                        .send(frame)
                        .await
                        .map_err(|_| PeerLinkSendError::Closed);
                }
                PeerLinkSnapshot::Down => return Err(PeerLinkSendError::Closed),
                PeerLinkSnapshot::Dormant(gate) => {
                    if parked_permit.is_none() {
                        parked_permit = Some(
                            Arc::clone(&gate.permits)
                                .try_acquire_owned()
                                .map_err(|_| PeerLinkSendError::Busy)?,
                        );
                    }
                    gate.demand.notify_one();
                    let effective_deadline = std::cmp::min(wait_deadline, gate.deadline);
                    let now = Instant::now();
                    if now >= effective_deadline {
                        return if gate.deadline <= wait_deadline {
                            Err(PeerLinkSendError::Closed)
                        } else {
                            Err(PeerLinkSendError::Busy)
                        };
                    }
                    tokio::select! {
                        () = notified => {},
                        () = sleep(effective_deadline.saturating_duration_since(now)) => {
                            return if gate.deadline <= wait_deadline {
                                Err(PeerLinkSendError::Closed)
                            } else {
                                Err(PeerLinkSendError::Busy)
                            };
                        }
                    }
                }
            }
        }
    }
}

enum PeerLinkSnapshot {
    Down,
    Active(SessionHandle),
    Dormant(Arc<DormantDemandGate>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MutationGateState {
    Open,
    Closed(String),
}

#[derive(Clone)]
pub(crate) struct SessionFacts {
    pub peer_incarnation: String,
    pub peer_ledger_epoch: String,
    pub peer_effects_v1: bool,
    pub peer_max_body: u64,
}

/// Default per-peer logical body budget for retained origin outcomes.
const ORIGIN_SEND_LOG_HARD_CAP_BYTES: u64 = 1 << 30;
/// A drained peer resumes only after retained usage falls below this lower bound.
const ORIGIN_SEND_LOG_RECOVERY_BYTES: u64 = ORIGIN_SEND_LOG_HARD_CAP_BYTES * 3 / 4;
/// Start body compaction before the admission budget is completely exhausted.
const ORIGIN_SEND_LOG_COMPACTION_TRIGGER_BYTES: u64 = ORIGIN_SEND_LOG_HARD_CAP_BYTES * 7 / 8;

struct OriginSendLogCapacity {
    /// Present bytes in recorded bodies, not SQLite file allocation.
    recorded_body_bytes: u64,
    /// Rows found during startup have no live guard, but still reserve a body.
    restarted_reservations: HashMap<EffectRef, u64>,
    /// Once high usage drains admission, a compaction pass must establish the
    /// lower recovery bound before new calls can enter again.
    drained: bool,
    /// A peer runtime reconstructs the durable snapshot before opening a session.
    ready: bool,
    /// The local profile's advertised response-body bound is durable enough to
    /// use again after restart, unlike a transient negotiated session fact.
    reservation_bytes: u64,
    hard_cap_bytes: u64,
    recovery_bytes: u64,
}

impl OriginSendLogCapacity {
    fn new(reservation_bytes: u64, ready: bool) -> Self {
        Self {
            recorded_body_bytes: 0,
            restarted_reservations: HashMap::new(),
            drained: false,
            ready,
            reservation_bytes,
            hard_cap_bytes: ORIGIN_SEND_LOG_HARD_CAP_BYTES,
            recovery_bytes: ORIGIN_SEND_LOG_RECOVERY_BYTES,
        }
    }
}

struct AdmissionSession {
    handle: SessionHandle,
    generation: u64,
    facts: SessionFacts,
    fence: CancellationToken,
}

#[derive(Default)]
struct GenerationObligations {
    minting: bool,
    committing: usize,
    armed: usize,
    recovery_owned: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderLifecycle {
    Registering,
    Active,
    Draining,
}

struct ProviderGeneration {
    lifecycle: ProviderLifecycle,
    accepted_futures: usize,
    serve_terminated: bool,
    force_cancel: CancellationToken,
}

/// The generation-bearing authority state handed to the forwarder.
///
/// The exposure value is kept as the optional org-grant projection rather than
/// copying the static profile. `None` therefore retains the static fallback,
/// while `Some([])` remains an explicit deny-all authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthoritySnapshot {
    pub effective_verified: bool,
    pub org_grant_exposure: Option<Arc<[ExposeEntry]>>,
    pub exposure_indeterminate: bool,
    pub session_generation: u64,
    pub authority_generation: u64,
    pub local_membership_generation: u64,
    pub exposure_provenance: ExposureProvenance,
    pub exposure_generation: u64,
}

struct PeerAdmissionState {
    tombstoned: bool,
    tombstone_token: CancellationToken,
    /// Reversible roster membership fence. This is separate from the permanent
    /// device tombstone latch and is reset by a later durable grant.
    membership_latched: bool,
    membership_token: CancellationToken,
    roster_entry: Option<RosterEntry>,
    /// The result of the atomic org transport predicate, held until this
    /// generation reaches the final-install authority boundary.
    org_transport_gate: OrgTransportGate,
    gate: MutationGateState,
    gate_generation: u64,
    session: Option<AdmissionSession>,
    session_generation: u64,
    /// Optional compiled org authority. `None` means the static profile is
    /// still authoritative; `Some([])` is an explicit deny-all grant.
    org_grant_exposure: Option<Arc<[ExposeEntry]>>,
    /// A durable exposure read failed, so `None` must not be interpreted as the
    /// valid static fallback until the stored authority is readable again.
    exposure_indeterminate: bool,
    exposure_provenance: ExposureProvenance,
    /// An authority change prevents calls that captured the previous snapshot
    /// from reaching dispatch. The generation value lets the final
    /// authorization check detect that change.
    authority_generation: u64,
    /// Reserved for a future compare-and-swap operation that will safely update
    /// in-memory exposure while reconciling it with the current org-grant
    /// authority; it is currently unused.
    exposure_generation: u64,
    /// Identifies the reconcile that owns the provisional phase-2 latch.
    /// Reconciles are serialized by `reconcile_lock`, but the token makes the
    /// phase-4 publish and CAS rollback checks explicit and fail closed.
    latch_owner: Option<u64>,
    pending_exposure_retry: Option<ExposureRetryRequest>,
    exposure_retry_worker_active: bool,
    #[cfg(test)]
    exposure_retry_workers_spawned: u64,
    demand_generation: u64,
    demand_capacity: Arc<Semaphore>,
    generations: BTreeMap<u64, GenerationObligations>,
    next_provider_generation: u64,
    providers: BTreeMap<u64, ProviderGeneration>,
    next_guard_id: u64,
    guards: BTreeMap<u64, GuardEntry>,
    /// A per-peer set is sufficient because each PeerAdmission owns one peer.
    /// A `None`-stamped mint matches every member and therefore fails closed.
    compaction_active: HashSet<String>,
    /// Epochs observed by live guards or compaction passes. This lets a NULL
    /// guard's resolution recheck every epoch it could have blocked.
    compaction_epochs: HashSet<String>,
    /// In-memory mirror used by the pre-admission check; never query SQLite
    /// while this authority lock is held.
    origin_send_log: OriginSendLogCapacity,
    inbound_dispatches: usize,
    /// Test-only: force `mint_guard_locked` to return Busy independently of an
    /// active compaction fence.
    #[cfg(test)]
    test_force_mint_busy: bool,
}

/// Synchronous authority for privileges tied to one peer session.
/// The lock protects only in-memory state and is never held across I/O or await.
pub(crate) struct PeerAdmission {
    state: StdMutex<PeerAdmissionState>,
    /// Distinct from the synchronous authority lock: this async lock spans
    /// durable exposure I/O without blocking admission or authority readers.
    reconcile_lock: Arc<Mutex<()>>,
    reconcile_sequence: AtomicU64,
    exposure_context: Option<(PublicKey, Arc<FedStore>)>,
    exposure_retry_shutdown: CancellationToken,
    reconnect_authority: Option<(PublicKey, Arc<RosterAuthority>)>,
    local_membership: Arc<LocalMembershipAuthority>,
    changed: Notify,
    /// Coalesced wakeups for the per-peer origin body compactor.
    compaction_quiescent: Notify,
    /// Admission-side capacity wakeups share the compactor's bounded schedule.
    compaction_capacity: Notify,
    #[cfg(test)]
    after_compaction_store: StdMutex<Option<TestCompactionPause>>,
    health: Option<(Arc<HealthState>, String)>,
}

#[cfg(test)]
struct TestCompactionPause {
    entered: oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

fn exposure_entries_equal(left: &[ExposeEntry], right: &[ExposeEntry]) -> bool {
    left.len() == right.len() && left.iter().all(|entry| right.contains(entry))
}

fn exposure_intersection(left: &[ExposeEntry], right: &[ExposeEntry]) -> Vec<ExposeEntry> {
    left.iter()
        .filter(|entry| right.contains(entry))
        .cloned()
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExposureCasOutcome {
    Won,
    Lost,
    Exhausted,
}

#[derive(Debug, Clone)]
struct ExposureRetryRequest {
    token: u64,
    cas_base: u64,
    phase2_authority: u64,
    target: Option<Arc<[ExposeEntry]>>,
    record: DurableExposureRecord,
}

fn install_exposure_record_locked(state: &mut PeerAdmissionState, record: DurableExposureRecord) {
    state.org_grant_exposure = record.org_grant_exposure.map(Arc::from);
    state.exposure_provenance = record.exposure_provenance;
    state.exposure_generation = record.exposure_generation;
    state.authority_generation = record.authority_generation;
    state.exposure_indeterminate = false;
}

fn mark_exposure_indeterminate_locked(state: &mut PeerAdmissionState) -> bool {
    if state.exposure_indeterminate {
        return true;
    }
    state.exposure_indeterminate = true;
    state.latch_owner = None;
    state.pending_exposure_retry = None;
    let Some(next_authority) = state.authority_generation.checked_add(1) else {
        return false;
    };
    state.authority_generation = next_authority;
    true
}

fn install_recovered_exposure_record_locked(
    state: &mut PeerAdmissionState,
    record: DurableExposureRecord,
) -> bool {
    let Some(next_authority) = state
        .authority_generation
        .max(record.authority_generation)
        .checked_add(1)
    else {
        return false;
    };
    state.org_grant_exposure = record.org_grant_exposure.map(Arc::from);
    state.exposure_provenance = record.exposure_provenance;
    state.exposure_generation = record.exposure_generation;
    state.authority_generation = next_authority;
    state.exposure_indeterminate = false;
    state.latch_owner = None;
    state.pending_exposure_retry = None;
    true
}

impl PeerAdmission {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(PeerAdmissionState {
                tombstoned: false,
                tombstone_token: CancellationToken::new(),
                membership_latched: true,
                membership_token: CancellationToken::new(),
                roster_entry: None,
                org_transport_gate: OrgTransportGate::new(),
                gate: MutationGateState::Closed("no active session".to_string()),
                gate_generation: 0,
                session: None,
                session_generation: 0,
                org_grant_exposure: None,
                exposure_indeterminate: false,
                exposure_provenance: ExposureProvenance::Local,
                authority_generation: 0,
                exposure_generation: 0,
                latch_owner: None,
                pending_exposure_retry: None,
                exposure_retry_worker_active: false,
                #[cfg(test)]
                exposure_retry_workers_spawned: 0,
                demand_generation: 0,
                demand_capacity: Arc::new(Semaphore::new(1)),
                generations: BTreeMap::from([(0, GenerationObligations::default())]),
                next_provider_generation: 1,
                providers: BTreeMap::new(),
                next_guard_id: 1,
                guards: BTreeMap::new(),
                compaction_active: HashSet::new(),
                compaction_epochs: HashSet::new(),
                origin_send_log: OriginSendLogCapacity::new(DEFAULT_MAX_BODY_BYTES, true),
                inbound_dispatches: 0,
                #[cfg(test)]
                test_force_mint_busy: false,
            }),
            reconcile_lock: Arc::new(Mutex::new(())),
            reconcile_sequence: AtomicU64::new(1),
            exposure_context: None,
            exposure_retry_shutdown: CancellationToken::new(),
            reconnect_authority: None,
            local_membership: LocalMembershipAuthority::new(),
            changed: Notify::new(),
            compaction_quiescent: Notify::new(),
            compaction_capacity: Notify::new(),
            #[cfg(test)]
            after_compaction_store: StdMutex::new(None),
            health: None,
        })
    }

    fn new_for_peer(
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
    ) -> Arc<Self> {
        let mut authority = Self::new();
        let authority_mut = Arc::get_mut(&mut authority).expect("new authority has one owner");
        authority_mut.health = Some((health, peer_name));
        authority_mut
            .state
            .get_mut()
            .expect("new authority lock is not poisoned")
            .origin_send_log = OriginSendLogCapacity::new(reservation_bytes, true);
        #[cfg(test)]
        authority.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
        authority
    }

    fn new_for_peer_with_exposure(
        store: Arc<FedStore>,
        peer: PublicKey,
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
    ) -> Arc<Self> {
        let mut authority = Self::new_for_peer(health, peer_name, reservation_bytes);
        let authority_mut = Arc::get_mut(&mut authority).expect("new authority has one owner");
        authority_mut.exposure_context = Some((peer, Arc::clone(&store)));

        // Restart reload (spec §6): reconstruct the in-memory exposure
        // authority from the durable fed_exposure record BEFORE admission
        // opens, so a restarted peer never serves from a stale or widened
        // in-memory state. The durable record supplies the effective set,
        // provenance, and BOTH generation counters; a missing row leaves the
        // initial state (None / Local / 0 / 0) so the first reconcile uses the
        // static fallback as D0 (spec §5.5). This read happens before the
        // authority is live, so the authority lock is never held over store
        // I/O (F3).
        match store.exposure_record(peer) {
            Ok(Some(record)) => {
                let state = authority_mut
                    .state
                    .get_mut()
                    .expect("new authority lock is not poisoned");
                install_exposure_record_locked(state, record);
                state.latch_owner = None;
            }
            Ok(None) => {
                // No durable record: the initial state (already set by `new`)
                // is correct. The first reconcile uses the static fallback as
                // D0 with exposure_generation = 0 as the CAS base.
            }
            Err(error) => {
                let state = authority_mut
                    .state
                    .get_mut()
                    .expect("new authority lock is not poisoned");
                if !mark_exposure_indeterminate_locked(state) {
                    log::error!(
                        "exposure authority generation exhausted while latching restart failure for {}",
                        peer.fingerprint()
                    );
                }
                log::error!(
                    "restart reload of durable exposure failed for {}; \
                     exposure remains indeterminate and denied until recovery: {error}",
                    peer.fingerprint()
                );
            }
        }
        authority
    }

    #[allow(dead_code)]
    fn new_for_peer_with_reconnect_authority(
        store: Arc<FedStore>,
        peer: PublicKey,
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
        roster: Arc<RosterAuthority>,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Self::new_for_peer_with_reconnect_authority_and_local(
            store,
            peer,
            health,
            peer_name,
            reservation_bytes,
            roster,
            shutdown,
            LocalMembershipAuthority::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_for_peer_with_reconnect_authority_and_local(
        store: Arc<FedStore>,
        peer: PublicKey,
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
        roster: Arc<RosterAuthority>,
        shutdown: CancellationToken,
        local_membership: Arc<LocalMembershipAuthority>,
    ) -> Arc<Self> {
        let mut authority =
            Self::new_for_peer_with_exposure(store, peer, health, peer_name, reservation_bytes);
        let authority_mut = Arc::get_mut(&mut authority).expect("new authority has one owner");
        authority_mut.reconnect_authority = Some((peer, roster));
        authority_mut.exposure_retry_shutdown = shutdown;
        authority_mut.local_membership = local_membership;
        authority
    }

    fn checked_generation_increment(value: u64, counter: &'static str) -> Option<u64> {
        value.checked_add(1).or_else(|| {
            log::error!("{counter} exhausted; refusing the authority transition");
            None
        })
    }

    /// Reconstruct the current roster-derived target before this authority is
    /// reachable. Active org members require their A2 claim and therefore keep
    /// the durable projection; every non-member target is the static profile.
    fn prime_exposure_retry_from_roster(
        &self,
        entry: &RosterEntry,
        static_expose: &[ExposeEntry],
    ) -> bool {
        if matches!(
            entry.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ) {
            return false;
        }
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if state.exposure_indeterminate {
            return false;
        }
        let durable_effective = state.org_grant_exposure.as_deref().unwrap_or(static_expose);
        if state.exposure_provenance == ExposureProvenance::Local
            && exposure_entries_equal(durable_effective, static_expose)
        {
            return false;
        }
        let Some(next_authority) =
            Self::checked_generation_increment(state.authority_generation, "authority_generation")
        else {
            Self::close_locked(&mut state, "authority generation exhausted");
            return false;
        };
        let Some(next_exposure) = state.exposure_generation.checked_add(1) else {
            Self::close_locked(&mut state, "exposure generation exhausted");
            return false;
        };
        let token = self.reconcile_sequence.fetch_add(1, Ordering::Relaxed);
        let intersection = exposure_intersection(durable_effective, static_expose);
        let request = ExposureRetryRequest {
            token,
            cas_base: state.exposure_generation,
            phase2_authority: next_authority,
            target: None,
            record: DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: next_exposure,
                authority_generation: next_authority,
            },
        };
        state.org_grant_exposure = Some(intersection.into());
        state.exposure_provenance = ExposureProvenance::Local;
        state.authority_generation = next_authority;
        state.latch_owner = Some(token);
        state.pending_exposure_retry = Some(request);
        drop(state);
        self.changed.notify_waiters();
        true
    }

    fn effective_verified_locked(state: &PeerAdmissionState) -> bool {
        !state.membership_latched
            && state
                .roster_entry
                .as_ref()
                .is_some_and(RosterEntry::effective_verified)
    }

    fn exposure_indeterminate(&self) -> bool {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .exposure_indeterminate
    }

    #[cfg(test)]
    pub(crate) fn mark_exposure_indeterminate(&self) -> bool {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        let changed = !state.exposure_indeterminate;
        let advanced = mark_exposure_indeterminate_locked(&mut state);
        drop(state);
        if changed {
            self.changed.notify_waiters();
        }
        advanced
    }

    pub(crate) fn authority_snapshot(&self) -> AuthoritySnapshot {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.state.lock().expect("peer admission lock poisoned");
        AuthoritySnapshot {
            effective_verified: Self::effective_verified_locked(&state),
            org_grant_exposure: state.org_grant_exposure.clone(),
            exposure_indeterminate: state.exposure_indeterminate,
            session_generation: state
                .session
                .as_ref()
                .map_or(state.session_generation, |session| session.generation),
            authority_generation: state.authority_generation,
            local_membership_generation: local.generation,
            exposure_provenance: state.exposure_provenance,
            exposure_generation: state.exposure_generation,
        }
    }

    /// This setter only publishes the new capability authority. It updates the
    /// authority atomically under the state lock and fails closed; reconciliation
    /// and its serialized caller are implemented separately.
    #[allow(dead_code)]
    pub(crate) fn set_org_grant_exposure(
        &self,
        exposure: Option<Vec<ExposeEntry>>,
        provenance: ExposureProvenance,
    ) -> bool {
        let exposure = exposure.map(Arc::from);
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        let changed =
            state.org_grant_exposure != exposure || state.exposure_provenance != provenance;
        if !changed {
            return true;
        }
        let Some(next_generation) =
            Self::checked_generation_increment(state.authority_generation, "authority_generation")
        else {
            Self::close_locked(&mut state, "authority generation exhausted");
            let gate = state.gate.clone();
            drop(state);
            self.mirror_gate(&gate);
            self.changed.notify_waiters();
            return false;
        };
        state.org_grant_exposure = exposure;
        state.exposure_provenance = provenance;
        state.authority_generation = next_generation;
        drop(state);
        self.changed.notify_waiters();
        true
    }

    fn recover_indeterminate_exposure_locked(
        &self,
        peer: PublicKey,
        store: &FedStore,
    ) -> Result<bool, StoreError> {
        if !self.exposure_indeterminate() {
            return Ok(false);
        }
        let record = store
            .exposure_record(peer)?
            .unwrap_or(DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                authority_generation: 0,
            });
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if !state.exposure_indeterminate {
            return Ok(false);
        }
        if !install_recovered_exposure_record_locked(&mut state, record) {
            return Err(StoreError::Backend(
                "authority_generation exhausted while resolving exposure".to_string(),
            ));
        }
        drop(state);
        self.changed.notify_waiters();
        Ok(true)
    }

    async fn recover_indeterminate_exposure(&self) -> Result<bool, StoreError> {
        let Some((peer, store)) = self.exposure_context.as_ref().cloned() else {
            return Ok(false);
        };
        let _reconcile_guard = self.reconcile_lock.lock().await;
        self.recover_indeterminate_exposure_locked(peer, &store)
    }

    fn exposure_retry_is_current_locked(
        state: &PeerAdmissionState,
        request: &ExposureRetryRequest,
    ) -> bool {
        state.latch_owner == Some(request.token)
            && state.authority_generation == request.phase2_authority
            && state
                .pending_exposure_retry
                .as_ref()
                .is_some_and(|pending| pending.token == request.token)
    }

    fn enqueue_exposure_retry(self: &Arc<Self>, request: ExposureRetryRequest) {
        let spawn = {
            let mut state = self.state.lock().expect("peer admission lock poisoned");
            if state.latch_owner != Some(request.token)
                || state.authority_generation != request.phase2_authority
            {
                return;
            }
            state.pending_exposure_retry = Some(request);
            if state.exposure_retry_worker_active {
                false
            } else {
                state.exposure_retry_worker_active = true;
                #[cfg(test)]
                {
                    state.exposure_retry_workers_spawned += 1;
                }
                true
            }
        };
        if spawn {
            let authority = Arc::clone(self);
            tokio::spawn(async move { authority.run_exposure_retry_worker().await });
        }
    }

    fn ensure_exposure_retry_worker(self: &Arc<Self>) {
        let spawn = {
            let mut state = self.state.lock().expect("peer admission lock poisoned");
            if state.pending_exposure_retry.is_none() || state.exposure_retry_worker_active {
                false
            } else {
                state.exposure_retry_worker_active = true;
                #[cfg(test)]
                {
                    state.exposure_retry_workers_spawned += 1;
                }
                true
            }
        };
        if spawn {
            let authority = Arc::clone(self);
            tokio::spawn(async move { authority.run_exposure_retry_worker().await });
        }
    }

    fn finish_exposure_retry_worker(&self) {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .exposure_retry_worker_active = false;
    }

    fn mark_exposure_retry_indeterminate(&self, request: &ExposureRetryRequest) -> bool {
        let changed = {
            let mut state = self.state.lock().expect("peer admission lock poisoned");
            if !Self::exposure_retry_is_current_locked(&state, request) {
                false
            } else {
                let was_indeterminate = state.exposure_indeterminate;
                let _ = mark_exposure_indeterminate_locked(&mut state);
                !was_indeterminate
            }
        };
        if changed {
            self.changed.notify_waiters();
        }
        changed
    }

    fn install_exposure_cas_winner(
        &self,
        peer: PublicKey,
        store: &FedStore,
        request: &ExposureRetryRequest,
    ) -> bool {
        let winning = match store.exposure_record(peer) {
            Ok(Some(record)) => record,
            Ok(None) => DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                authority_generation: 0,
            },
            Err(error) => {
                log::error!(
                    "exposure CAS winner read failed for {}; authority is indeterminate: {error}",
                    peer.fingerprint()
                );
                let _ = self.mark_exposure_retry_indeterminate(request);
                return false;
            }
        };
        let installed = {
            let mut state = self.state.lock().expect("peer admission lock poisoned");
            if !Self::exposure_retry_is_current_locked(&state, request) {
                false
            } else {
                install_exposure_record_locked(&mut state, winning);
                state.latch_owner = None;
                state.pending_exposure_retry = None;
                true
            }
        };
        if installed {
            self.changed.notify_waiters();
        }
        installed
    }

    fn publish_exposure_retry_commit(
        &self,
        request: &ExposureRetryRequest,
        committed: DurableExposureRecord,
    ) -> bool {
        let published = {
            let mut state = self.state.lock().expect("peer admission lock poisoned");
            let committed_target = committed.org_grant_exposure
                == request.record.org_grant_exposure
                && committed.exposure_provenance == request.record.exposure_provenance
                && committed.exposure_generation == request.record.exposure_generation
                && committed.authority_generation == request.record.authority_generation;
            if Self::exposure_retry_is_current_locked(&state, request) && committed_target {
                state.org_grant_exposure = request.target.clone();
                state.exposure_provenance = committed.exposure_provenance;
                state.exposure_generation = committed.exposure_generation;
                state.authority_generation = committed.authority_generation;
                state.latch_owner = None;
                state.pending_exposure_retry = None;
                true
            } else {
                false
            }
        };
        if published {
            self.changed.notify_waiters();
        }
        published
    }

    async fn run_exposure_retry_worker(self: Arc<Self>) {
        let Some((peer, store)) = self.exposure_context.as_ref().cloned() else {
            self.finish_exposure_retry_worker();
            return;
        };
        let mut backoff = EXPOSURE_RECOVERY_RETRY_INITIAL;
        loop {
            tokio::select! {
                () = self.exposure_retry_shutdown.cancelled() => {
                    self.finish_exposure_retry_worker();
                    return;
                }
                () = sleep(backoff) => {}
            }
            let _reconcile_guard = tokio::select! {
                () = self.exposure_retry_shutdown.cancelled() => {
                    self.finish_exposure_retry_worker();
                    return;
                }
                guard = self.reconcile_lock.lock() => guard,
            };
            let request = {
                let mut state = self.state.lock().expect("peer admission lock poisoned");
                let request = state.pending_exposure_retry.clone();
                match request {
                    Some(request) if Self::exposure_retry_is_current_locked(&state, &request) => {
                        request
                    }
                    _ => {
                        state.pending_exposure_retry = None;
                        state.exposure_retry_worker_active = false;
                        return;
                    }
                }
            };

            match store.exposure_compare_and_swap(peer, request.cas_base, &request.record) {
                Ok(true) => match store.exposure_record(peer) {
                    Ok(Some(committed)) => {
                        let _ = self.publish_exposure_retry_commit(&request, committed);
                    }
                    Ok(None) => {
                        log::error!(
                            "exposure retry committed for {} but the durable row is absent; authority is indeterminate",
                            peer.fingerprint()
                        );
                        let _ = self.mark_exposure_retry_indeterminate(&request);
                    }
                    Err(error) => {
                        log::error!(
                            "exposure retry publish read failed for {}; authority is indeterminate: {error}",
                            peer.fingerprint()
                        );
                        let _ = self.mark_exposure_retry_indeterminate(&request);
                    }
                },
                Ok(false) => {
                    let _ = self.install_exposure_cas_winner(peer, &store, &request);
                }
                Err(error) => {
                    log::warn!(
                        "exposure retry failed for {} at generation {}: {error}",
                        peer.fingerprint(),
                        request.cas_base
                    );
                    backoff = (backoff * 2).min(EXPOSURE_RECOVERY_RETRY_CAP);
                    continue;
                }
            }

            let mut state = self.state.lock().expect("peer admission lock poisoned");
            if state
                .pending_exposure_retry
                .as_ref()
                .is_some_and(|pending| pending.token == request.token)
            {
                state.pending_exposure_retry = None;
            }
            if state.pending_exposure_retry.is_none() {
                state.exposure_retry_worker_active = false;
                return;
            }
            backoff = EXPOSURE_RECOVERY_RETRY_INITIAL;
        }
    }

    #[cfg(test)]
    fn exposure_retry_state(&self) -> (bool, Option<u64>, u64) {
        let state = self.state.lock().expect("peer admission lock poisoned");
        (
            state.exposure_retry_worker_active,
            state
                .pending_exposure_retry
                .as_ref()
                .map(|request| request.token),
            state.exposure_retry_workers_spawned,
        )
    }

    #[cfg(test)]
    fn cancel_exposure_retry_for_test(&self) {
        self.exposure_retry_shutdown.cancel();
    }

    /// Reconcile the precompiled per-member exposure claim in four short-lock
    /// sections: read the durable row, publish the intersection, CAS the durable
    /// record, and publish the committed result. The async `reconcile_lock` is
    /// distinct from `state` and spans the durable CAS without holding the
    /// authority lock over store I/O.
    pub(crate) async fn reconcile_exposure(
        self: &Arc<Self>,
        claims: MemberExposureClaims,
        static_expose: &[ExposeEntry],
    ) -> bool {
        let Some((peer, store)) = self.exposure_context.as_ref().cloned() else {
            // Unit-only authorities have no durable peer identity and therefore
            // cannot accept an exposure authority transition.
            return false;
        };
        let _reconcile_guard = self.reconcile_lock.lock().await;
        // AbsentMember remains a no-change claim. When the baseline is
        // indeterminate, however, the same delivery is an opportunity to reload
        // the existing durable authority without synthesizing any target.
        if claims.presence == ExposureClaimPresence::AbsentMember {
            return match self.recover_indeterminate_exposure_locked(peer, &store) {
                Ok(_) => true,
                Err(error) => {
                    log::error!(
                        "exposure recovery read failed for {}; retaining indeterminate denial: {error}",
                        peer.fingerprint()
                    );
                    false
                }
            };
        }
        if self.exposure_indeterminate() {
            if let Err(error) = self.recover_indeterminate_exposure_locked(peer, &store) {
                log::error!(
                    "exposure recovery before reconcile failed for {}; retaining indeterminate denial: {error}",
                    peer.fingerprint()
                );
                return false;
            }
        }
        // Classify the authoritative-absent discriminant before the transition
        // read. Absence with no membership is the valid static fallback.
        let target = match claims.presence {
            ExposureClaimPresence::AbsentMember => unreachable!("handled above"),
            ExposureClaimPresence::AbsentNoMember => (None, ExposureProvenance::Local),
            ExposureClaimPresence::PresentEmpty => (
                Some(Arc::<[ExposeEntry]>::from(Vec::new())),
                ExposureProvenance::OrgGrant,
            ),
            ExposureClaimPresence::PresentNonEmpty => {
                let Some(exposure) = claims.federation_exposure else {
                    log::error!(
                        "present-nonempty exposure claim was missing its payload for {}",
                        peer.fingerprint()
                    );
                    return false;
                };
                if exposure.is_empty() {
                    log::error!(
                        "present-nonempty exposure claim was empty for {}; refusing transition",
                        peer.fingerprint()
                    );
                    return false;
                }
                (Some(exposure.into()), ExposureProvenance::OrgGrant)
            }
        };
        let durable = match store.exposure_record(peer) {
            Ok(record) => record,
            Err(error) => {
                log::error!(
                    "exposure reconcile read failed for {}; retaining fail-closed state: {error}",
                    peer.fingerprint()
                );
                return false;
            }
        };
        let static_expose = static_expose.to_vec();

        // Read the durable row while the reconcile lock is held, but never while
        // the synchronous authority lock is held. A missing row uses the static
        // profile expose set as its initial durable baseline.
        let (durable_effective, cas_base, durable_authority, current_provenance, live_latch) = {
            let mut state = self.state.lock().expect("peer admission lock poisoned");
            let live_latch = state
                .pending_exposure_retry
                .as_ref()
                .is_some_and(|request| Self::exposure_retry_is_current_locked(&state, request));
            let durable_present = durable.is_some();
            let record = durable.unwrap_or(DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                authority_generation: 0,
            });
            if !live_latch {
                state.pending_exposure_retry = None;
            }
            if durable_present
                && !live_latch
                && (state.exposure_generation != record.exposure_generation
                    || state.org_grant_exposure.as_deref() != record.org_grant_exposure.as_deref()
                    || state.exposure_provenance != record.exposure_provenance
                    || state.authority_generation != record.authority_generation)
            {
                // A durable row may predate this process, but it must never
                // overwrite a retained same-generation D∩T retry latch.
                install_exposure_record_locked(&mut state, record.clone());
                state.latch_owner = None;
            }
            let durable_authority = if durable_present {
                record.authority_generation
            } else {
                state.authority_generation
            };
            (
                record.org_grant_exposure.map(Arc::from),
                record.exposure_generation,
                durable_authority,
                record.exposure_provenance,
                live_latch,
            )
        };
        let durable_effective = durable_effective.as_deref().unwrap_or(&static_expose);
        let target_effective = target.0.as_deref().unwrap_or(&static_expose);
        if !live_latch
            && exposure_entries_equal(durable_effective, target_effective)
            && current_provenance == target.1
        {
            // A pure reassertion is intentionally not versioned or persisted.
            return true;
        }

        let intersection = exposure_intersection(durable_effective, target_effective);
        let narrows = !exposure_entries_equal(&intersection, durable_effective);
        let provenance_changes = current_provenance != target.1;
        let token = self.reconcile_sequence.fetch_add(1, Ordering::Relaxed);
        let provisional = narrows || provenance_changes || live_latch;
        let phase2_authority = {
            let mut state = self.state.lock().expect("peer admission lock poisoned");
            let next_authority = if provisional {
                let authority_base = state.authority_generation.max(durable_authority);
                let Some(next) =
                    Self::checked_generation_increment(authority_base, "authority_generation")
                else {
                    Self::close_locked(&mut state, "authority generation exhausted");
                    let gate = state.gate.clone();
                    drop(state);
                    self.mirror_gate(&gate);
                    self.changed.notify_waiters();
                    return false;
                };
                state.authority_generation = next;
                next
            } else {
                // A pure widening remains at D until the durable record wins.
                state.authority_generation = durable_authority;
                durable_authority
            };
            // A newer serialized reconcile invalidates any queued request before
            // publishing its own intersection and latch-owner token.
            state.pending_exposure_retry = None;
            state.org_grant_exposure = Some(intersection.into());
            state.exposure_provenance = target.1;
            state.exposure_generation = cas_base;
            state.latch_owner = Some(token);
            next_authority
        };
        self.changed.notify_waiters();
        // Test-only observation point after the fail-closed intersection is installed and before durable storage is touched.
        #[cfg(any(test, feature = "fault-hooks"))]
        store.fault_hooks().check(FaultPoint::ExposureAfterLatch);

        let next_exposure_generation = match cas_base.checked_add(1) {
            Some(next) => next,
            None => {
                log::error!(
                    "exposure generation exhausted for {}; fencing the peer",
                    peer.fingerprint()
                );
                self.close("exposure generation exhausted");
                return false;
            }
        };
        let persisted_authority = if provisional {
            phase2_authority
        } else {
            match Self::checked_generation_increment(phase2_authority, "authority_generation") {
                Some(next) => next,
                None => {
                    self.close("authority generation exhausted");
                    return false;
                }
            }
        };
        let record = DurableExposureRecord {
            org_grant_exposure: target.0.as_deref().map(<[ExposeEntry]>::to_vec),
            exposure_provenance: target.1,
            exposure_generation: next_exposure_generation,
            authority_generation: persisted_authority,
        };
        let request = ExposureRetryRequest {
            token,
            cas_base,
            phase2_authority,
            target: target.0.clone(),
            record,
        };
        {
            let mut state = self.state.lock().expect("peer admission lock poisoned");
            if state.latch_owner != Some(token) || state.authority_generation != phase2_authority {
                return false;
            }
            state.pending_exposure_retry = Some(request.clone());
        }

        // Retry transient durable errors without releasing per-peer
        // serialization. A failed accepted narrowing remains latched, so it
        // cannot re-enable a withdrawn capability.
        let mut cas_outcome = ExposureCasOutcome::Exhausted;
        for attempt in 0..3 {
            match store.exposure_compare_and_swap(peer, cas_base, &request.record) {
                Ok(true) => {
                    cas_outcome = ExposureCasOutcome::Won;
                    break;
                }
                Ok(false) => {
                    cas_outcome = ExposureCasOutcome::Lost;
                    break;
                }
                Err(error) => {
                    log::warn!(
                        "exposure CAS attempt {} failed for {}: {error}",
                        attempt + 1,
                        peer.fingerprint()
                    );
                    if attempt < 2 {
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
        match cas_outcome {
            ExposureCasOutcome::Exhausted => {
                // Keep D∩T and hand the same generation/target to one serialized
                // backoff worker. The worker validates this latch-owner token
                // before every later CAS.
                self.enqueue_exposure_retry(request);
                false
            }
            ExposureCasOutcome::Lost => {
                // Only a genuine CAS miss may install the complete durable winner.
                let _ = self.install_exposure_cas_winner(peer, &store, &request);
                false
            }
            ExposureCasOutcome::Won => {
                #[cfg(any(test, feature = "fault-hooks"))]
                store
                    .fault_hooks()
                    .check(FaultPoint::ExposureAfterCommitBeforePublish);

                let committed = match store.exposure_record(peer) {
                    Ok(Some(record)) => record,
                    Ok(None) => {
                        log::error!(
                            "exposure CAS committed for {} but the durable row is absent",
                            peer.fingerprint()
                        );
                        self.enqueue_exposure_retry(request);
                        return false;
                    }
                    Err(error) => {
                        log::error!(
                            "exposure publish read failed for {}; retaining latch for retry: {error}",
                            peer.fingerprint()
                        );
                        self.enqueue_exposure_retry(request);
                        return false;
                    }
                };
                self.publish_exposure_retry_commit(&request, committed)
            }
        }
    }

    fn mirror_gate(&self, gate: &MutationGateState) {
        let Some((health, peer_name)) = self.health.as_ref() else {
            return;
        };
        match gate {
            MutationGateState::Open => health.set_gate_open(peer_name),
            MutationGateState::Closed(reason) => health.set_gate_closed(peer_name, reason),
        }
    }

    fn bind_session(
        &self,
        handle: SessionHandle,
        negotiated: &NegotiatedSession,
        poisoned: bool,
    ) -> Option<(u64, u64, CancellationToken)> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if state.tombstoned
            || !local.allows_new
            || !self.new_session_allowed_locked(&state, unix_now_ms())
        {
            return None;
        }
        let Some(next_session_generation) =
            Self::checked_generation_increment(state.session_generation, "session_generation")
        else {
            Self::close_locked(&mut state, "session generation exhausted");
            let gate = state.gate.clone();
            drop(state);
            self.mirror_gate(&gate);
            self.changed.notify_waiters();
            return None;
        };
        if let Some(previous) = state.session.take() {
            previous.handle.fence();
            previous.fence.cancel();
        }
        state.session_generation = next_session_generation;
        let generation = state.session_generation;
        state.org_transport_gate.start_generation(generation);
        state.gate_generation = state.gate_generation.wrapping_add(1);
        state.demand_generation = state.demand_generation.wrapping_add(1);
        state.demand_capacity = Arc::new(Semaphore::new(
            usize::try_from(negotiated.peer_max_in_flight)
                .unwrap_or(usize::MAX)
                .max(1),
        ));
        state.generations.entry(generation).or_default().minting = !poisoned;
        let fence = CancellationToken::new();
        state.session = Some(AdmissionSession {
            handle,
            generation,
            facts: SessionFacts {
                peer_incarnation: negotiated.peer_incarnation.clone(),
                peer_ledger_epoch: negotiated.peer_ledger_epoch.clone(),
                peer_effects_v1: negotiated.peer_supports_effects(),
                peer_max_body: negotiated.peer_max_body_bytes,
            },
            fence: fence.clone(),
        });
        state.gate = MutationGateState::Closed(if poisoned {
            "peer ledger epoch is poisoned".to_string()
        } else {
            "session recovery has not completed".to_string()
        });
        let gate = state.gate.clone();
        let authority_generation = state.authority_generation;
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
        Some((generation, authority_generation, fence))
    }

    fn final_install(
        &self,
        generation: u64,
        slot: &PeerLinkHandle,
        execution_budget: &ExecutionBudget,
        max_in_flight: usize,
    ) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        let valid = local.allows_new
            && !state.tombstoned
            && self.new_session_allowed_locked(&state, unix_now_ms())
            // This is the same generation-scoped authority lock as the
            // mutation gate: no final install can bypass an armed transport
            // refusal or accidentally consume another generation's result.
            && state.org_transport_gate.is_admitted(generation)
            && state.session.as_ref().is_some_and(|session| {
                session.generation == generation && !session.fence.is_cancelled()
            })
            && !matches!(
                state.gate,
                MutationGateState::Closed(ref reason) if reason == "peer ledger epoch is poisoned"
            );
        if !valid {
            return false;
        }
        let session = state
            .session
            .as_ref()
            .expect("validated session disappeared");
        log::trace!(
            "opening peer admission generation {generation}: incarnation={}, epoch={}, effects_v1={}, body_cap={}",
            session.facts.peer_incarnation,
            session.facts.peer_ledger_epoch,
            session.facts.peer_effects_v1,
            session.facts.peer_max_body,
        );
        let exact_handle = session.handle.clone();
        // Resize while the authority lock still keeps this session closed to
        // inbound dispatch, so the new primary and its capacity linearize once.
        execution_budget.resize(max_in_flight);
        state.gate = MutationGateState::Open;
        state.generations.entry(generation).or_default().minting = true;
        slot.install(exact_handle);
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
        true
    }

    /// Hold the pure predicate result until `final_install` performs the
    /// generation and membership checks under the authority lock.
    fn hold_org_transport_result(
        &self,
        generation: u64,
        result: Result<OrgTransportAdmission, OrgBindingRefusal>,
    ) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        state.org_transport_gate.hold(generation, result);
        drop(state);
        self.changed.notify_waiters();
    }

    fn hold_pending_org_transport_result(
        &self,
        result: Result<OrgTransportAdmission, OrgBindingRefusal>,
    ) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        state.org_transport_gate.hold_pending(result);
        drop(state);
        self.changed.notify_waiters();
    }

    fn transport_gate_ready(&self) -> bool {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .org_transport_gate
            .ready_for_session()
    }

    fn down(&self, reason: &str) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        Self::close_locked(&mut state, reason);
        state.session = None;
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
    }

    fn close(&self, reason: &str) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        Self::close_locked(&mut state, reason);
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
    }

    fn publish_roster_entry(&self, entry: RosterEntry) -> bool {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if state.roster_entry.as_ref() != Some(&entry) {
            let Some(next_generation) = Self::checked_generation_increment(
                state.authority_generation,
                "authority_generation",
            ) else {
                Self::close_locked(&mut state, "authority generation exhausted");
                let gate = state.gate.clone();
                drop(state);
                self.mirror_gate(&gate);
                self.changed.notify_waiters();
                return false;
            };
            state.authority_generation = next_generation;
        }
        state.roster_entry = Some(entry.clone());
        state
            .org_transport_gate
            .set_required(matches!(entry.provenance, Provenance::OrgGrant(_)));
        state.membership_latched = !entry.effective_verified();
        if !state.membership_latched {
            state.membership_token = CancellationToken::new();
        }
        drop(state);
        self.changed.notify_waiters();
        true
    }

    /// Publish a downgrade before its durable write. The lock, gate, provider
    /// authority, and close signal all move together so no reader can admit a
    /// mutation after the downgrade becomes observable.
    fn publish_roster_downgrade(&self, entry: RosterEntry) -> bool {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if state.roster_entry.as_ref() != Some(&entry) {
            let Some(next_generation) = Self::checked_generation_increment(
                state.authority_generation,
                "authority_generation",
            ) else {
                Self::close_locked(&mut state, "authority generation exhausted");
                let gate = state.gate.clone();
                drop(state);
                self.mirror_gate(&gate);
                self.changed.notify_waiters();
                return false;
            };
            state.authority_generation = next_generation;
        }
        let hard_fence = matches!(
            entry.provenance,
            Provenance::OrgGrant(OrgMembership::Tombstoned)
        );
        state
            .org_transport_gate
            .set_required(matches!(entry.provenance, Provenance::OrgGrant(_)));
        state.roster_entry = Some(entry);
        state.membership_latched = true;
        for provider in state.providers.values_mut() {
            // DRAIN retires admission but deliberately does not cancel a
            // provider future: serving-side ledgered work owns its own terminal
            // deadline and must not be turned into a manufactured ambiguity.
            provider.lifecycle = ProviderLifecycle::Draining;
        }
        if hard_fence {
            state.membership_token.cancel();
            Self::close_locked(&mut state, "fed_tombstoned");
        } else {
            Self::close_gate_locked(&mut state, FED_SUSPENDED_BYE);
        }
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
        true
    }

    /// Latch the local membership axis in this peer's synchronous state. The
    /// shared authority is the source of truth; this local state only closes
    /// the mutation/provider gates and drives the existing drain machinery.
    fn publish_local_membership_downgrade(&self, hard_fence: bool) {
        let _local_barrier = self.local_membership.admission_barrier();
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        for provider in state.providers.values_mut() {
            provider.lifecycle = ProviderLifecycle::Draining;
        }
        if hard_fence {
            Self::close_locked(&mut state, "fed_tombstoned");
        } else {
            Self::close_gate_locked(&mut state, FED_SUSPENDED_BYE);
        }
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
    }

    fn effective_verified(&self) -> bool {
        let state = self.state.lock().expect("peer admission lock poisoned");
        Self::effective_verified_locked(&state)
    }

    /// Recheck every authorization predicate at the dispatch linearization
    /// point. The lock is held while the current trust and capability state are
    /// read and while the call is marked running, so a concurrent withdrawal
    /// cannot slip between validation and execution.
    pub(crate) fn final_start(
        self: &Arc<Self>,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
        snapshot: &AuthoritySnapshot,
    ) -> Option<InboundDispatchGuard> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        let session_valid = state.session.as_ref().is_some_and(|session| {
            session.generation == snapshot.session_generation && !session.fence.is_cancelled()
        });
        if state.tombstoned
            // Provably implied by `effective_verified_locked` below, which opens
            // with the same `!membership_latched`. Kept because this list reads as
            // the admission policy and a reader should not have to unfold a helper
            // to see that a latched membership refuses -- but it cannot be fenced
            // by a test, since no input satisfies it while the later term admits.
            || state.membership_latched
            || state.exposure_indeterminate
            || snapshot.exposure_indeterminate
            || state.tombstone_token.is_cancelled()
            || !session_valid
            || state.authority_generation != snapshot.authority_generation
            || !local.allows_new
            || local.generation != snapshot.local_membership_generation
            || !Self::effective_verified_locked(&state)
        {
            return None;
        }
        let exposed = match surface {
            CallSurfaceKind::Tool => {
                peer.exposes_tool(module, name, true, state.org_grant_exposure.as_deref())
            }
            CallSurfaceKind::Management => {
                peer.exposes_operation(module, name, true, state.org_grant_exposure.as_deref())
            }
        };
        if !exposed {
            return None;
        }
        state.inbound_dispatches = state.inbound_dispatches.checked_add(1)?;
        Some(InboundDispatchGuard {
            authority: Arc::downgrade(self),
        })
    }

    fn roster_entry(&self) -> Option<RosterEntry> {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .roster_entry
            .clone()
    }

    fn roster_version(&self) -> u64 {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .roster_entry
            .as_ref()
            .map_or(0, |entry| entry.roster_version)
    }

    fn membership_refused(&self) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local_refused = !self.local_membership.gate().allows_new;
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .membership_latched
            || local_refused
    }

    fn membership_refused_with_store(
        store: &FedStore,
        peer: &Peer,
        admission: &PeerAdmission,
    ) -> bool {
        if admission.membership_refused() {
            return true;
        }
        match store.roster_entry(peer.public_key) {
            Ok(Some(entry)) => !entry.effective_verified(),
            Ok(None) => true,
            Err(error) => {
                log::error!(
                    "membership lookup for {} failed; refusing reach: {error}",
                    peer.name
                );
                true
            }
        }
    }

    fn new_session_allowed(&self) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.state.lock().expect("peer admission lock poisoned");
        local.allows_new && self.new_session_allowed_locked(&state, unix_now_ms())
    }

    fn new_session_allowed_locked(&self, state: &PeerAdmissionState, now_ms: u64) -> bool {
        if state.tombstoned || state.membership_latched || state.exposure_indeterminate {
            return false;
        }
        let Some(entry) = state.roster_entry.as_ref() else {
            return false;
        };
        match self.reconnect_authority.as_ref() {
            Some((peer, roster)) => roster.org_session_admission_fresh(*peer, entry, now_ms),
            None => org_session_admission_fresh(entry, now_ms),
        }
    }

    fn membership_token(&self) -> CancellationToken {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .membership_token
            .clone()
    }

    fn publish_tombstone(&self) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        state.tombstoned = true;
        state.tombstone_token.cancel();
        Self::close_locked(&mut state, "peer tombstoned");
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
    }

    /// Clear only the tombstone axis. The roster latch remains authoritative,
    /// so a superseded peer cannot become admissible without a fresh pairing.
    fn clear_tombstone(&self) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if !state.tombstoned {
            return;
        }
        state.tombstoned = false;
        // Never uncancel the old token: guards and stale tasks retain the
        // cancellation observed when the tombstone was published.
        state.tombstone_token = CancellationToken::new();
        drop(state);
        self.changed.notify_waiters();
    }

    fn poison_epoch(&self, epoch: &str) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if state
            .session
            .as_ref()
            .is_some_and(|session| session.facts.peer_ledger_epoch == epoch)
        {
            Self::close_locked(&mut state, "peer ledger epoch is poisoned");
        }
        let gate = state.gate.clone();
        drop(state);
        if let Some((health, peer_name)) = self.health.as_ref() {
            health.set_poisoned_epoch(peer_name, Some(epoch.to_string()));
        }
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
    }

    fn is_tombstoned(&self) -> bool {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstoned
    }

    fn tombstone_token(&self) -> CancellationToken {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstone_token
            .clone()
    }

    fn try_register_provider(&self) -> Option<u64> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if !local.allows_new || state.tombstoned || state.membership_latched {
            return None;
        }
        let generation = state.next_provider_generation;
        state.next_provider_generation = state.next_provider_generation.wrapping_add(1);
        state.providers.insert(
            generation,
            ProviderGeneration {
                lifecycle: ProviderLifecycle::Registering,
                accepted_futures: 0,
                serve_terminated: false,
                force_cancel: CancellationToken::new(),
            },
        );
        Some(generation)
    }

    #[cfg(test)]
    fn register_provider(&self) -> u64 {
        self.try_register_provider()
            .expect("provider registration requires an admitted local membership")
    }

    fn activate_provider(&self, generation: u64) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        let old_generations_clear = state.providers.iter().all(|(old_generation, provider)| {
            *old_generation == generation
                || provider.lifecycle != ProviderLifecycle::Draining
                || (provider.serve_terminated
                    && Self::provider_quiescent_locked(&state, *old_generation))
        });
        let valid = local.allows_new
            && !state.tombstoned
            && !state.membership_latched
            && old_generations_clear
            && state
                .session
                .as_ref()
                .is_some_and(|session| !session.fence.is_cancelled());
        if valid {
            if let Some(provider) = state.providers.get_mut(&generation) {
                if provider.lifecycle == ProviderLifecycle::Registering {
                    provider.lifecycle = ProviderLifecycle::Active;
                    drop(state);
                    self.changed.notify_waiters();
                    return true;
                }
            }
        }
        false
    }

    fn abandon_provider(&self, generation: u64) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if state
            .providers
            .get(&generation)
            .is_some_and(|provider| provider.accepted_futures == 0)
        {
            state.providers.remove(&generation);
        }
        drop(state);
        self.changed.notify_waiters();
    }

    fn freeze_provider(&self, generation: u64) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if let Some(provider) = state.providers.get_mut(&generation) {
            provider.lifecycle = ProviderLifecycle::Draining;
        }
        drop(state);
        self.changed.notify_waiters();
    }

    fn provider_task_terminated(&self, generation: u64) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if let Some(provider) = state.providers.get_mut(&generation) {
            provider.serve_terminated = true;
        }
        drop(state);
        self.changed.notify_waiters();
    }

    #[cfg(test)]
    fn provider_lifecycle_count(&self, lifecycle: ProviderLifecycle) -> usize {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .providers
            .values()
            .filter(|provider| provider.lifecycle == lifecycle)
            .count()
    }

    #[cfg(test)]
    fn provider_count(&self) -> usize {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .providers
            .len()
    }

    #[cfg(test)]
    fn latest_provider_generation(&self) -> Option<u64> {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .providers
            .keys()
            .next_back()
            .copied()
    }

    fn force_cancel_provider(&self, generation: u64) {
        let token = self
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .providers
            .get(&generation)
            .map(|provider| provider.force_cancel.clone());
        if let Some(token) = token {
            token.cancel();
        }
    }

    fn provider_quiescent_locked(state: &PeerAdmissionState, generation: u64) -> bool {
        let accepted_clear = state
            .providers
            .get(&generation)
            .is_none_or(|provider| provider.accepted_futures == 0);
        let guards_clear = state.guards.values().all(|guard| {
            guard.provider_generation != Some(generation)
                || guard.state == MutationGuardState::Disarmed
        });
        accepted_clear && guards_clear
    }

    fn provider_has_no_ledgered_work(&self, generation: u64) -> bool {
        let state = self.state.lock().expect("peer admission lock poisoned");
        Self::provider_quiescent_locked(&state, generation)
    }

    fn provider_fully_quiescent(&self, generation: u64) -> bool {
        let state = self.state.lock().expect("peer admission lock poisoned");
        state
            .providers
            .get(&generation)
            .is_none_or(|provider| provider.serve_terminated)
            && Self::provider_quiescent_locked(&state, generation)
    }

    async fn wait_provider_fully_quiescent(&self, generation: u64) {
        loop {
            let notified = self.changed.notified();
            if self.provider_fully_quiescent(generation) {
                return;
            }
            notified.await;
        }
    }

    fn retire_provider(&self, generation: u64) -> bool {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        let fully_quiescent = state
            .providers
            .get(&generation)
            .is_none_or(|provider| provider.serve_terminated)
            && Self::provider_quiescent_locked(&state, generation);
        if !fully_quiescent {
            return false;
        }
        state.providers.remove(&generation);
        true
    }

    fn handler_permit(self: &Arc<Self>, generation: u64) -> Option<HandlerPermit> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if !local.allows_new || state.tombstoned || state.membership_latched {
            return None;
        }
        let facts = state
            .session
            .as_ref()
            .and_then(|session| (!session.fence.is_cancelled()).then(|| session.facts.clone()))?;
        let provider = state.providers.get_mut(&generation)?;
        if provider.lifecycle != ProviderLifecycle::Active {
            return None;
        }
        provider.accepted_futures += 1;
        Some(HandlerPermit {
            authority: Arc::clone(self),
            provider_generation: generation,
            force_cancel: provider.force_cancel.clone(),
            facts,
        })
    }

    fn origin_send_log_usage_locked(state: &PeerAdmissionState) -> u64 {
        let restarted = state
            .origin_send_log
            .restarted_reservations
            .values()
            .copied()
            .try_fold(0_u64, u64::checked_add)
            .unwrap_or(u64::MAX);
        let live = state
            .guards
            .values()
            .filter(|guard| guard.state != MutationGuardState::Disarmed)
            .map(|guard| guard.origin_reservation_bytes)
            .try_fold(0_u64, u64::checked_add)
            .unwrap_or(u64::MAX);
        state
            .origin_send_log
            .recorded_body_bytes
            .checked_add(restarted)
            .and_then(|total| total.checked_add(live))
            .unwrap_or(u64::MAX)
    }

    fn origin_send_log_near_hard_cap_locked(state: &PeerAdmissionState) -> bool {
        let trigger = if state.origin_send_log.hard_cap_bytes == ORIGIN_SEND_LOG_HARD_CAP_BYTES {
            ORIGIN_SEND_LOG_COMPACTION_TRIGGER_BYTES
        } else {
            state.origin_send_log.hard_cap_bytes.saturating_mul(7) / 8
        };
        Self::origin_send_log_usage_locked(state) >= trigger
    }

    fn release_origin_reservation_locked(state: &mut PeerAdmissionState, effect: &EffectRef) {
        if let Some(id) = state.guards.iter().find_map(|(id, guard)| {
            (guard.effect.as_ref() == Some(effect) && guard.origin_reservation_bytes != 0)
                .then_some(*id)
        }) {
            state.guards.get_mut(&id).unwrap().origin_reservation_bytes = 0;
        } else {
            state.origin_send_log.restarted_reservations.remove(effect);
        }
    }

    /// Rebuild origin capacity before this peer opens mutation admission. The
    /// store query completes before taking the authority lock.
    fn reconstruct_origin_send_log_capacity(&self, store: &FedStore, peer_fp: &str) -> bool {
        let snapshot = match store.send_log_capacity_snapshot(peer_fp) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                log::error!("send-log capacity reconstruction failed for {peer_fp}: {error}");
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.origin_send_log.ready = false;
                state.origin_send_log.drained = true;
                return false;
            }
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.origin_send_log.recorded_body_bytes = snapshot.recorded_body_bytes;
        state.origin_send_log.restarted_reservations = snapshot
            .unsettled_effects
            .into_iter()
            .map(|effect| (effect, state.origin_send_log.reservation_bytes))
            .collect();
        state.origin_send_log.ready = true;
        let usage = Self::origin_send_log_usage_locked(&state);
        state.origin_send_log.drained = usage >= state.origin_send_log.hard_cap_bytes;
        let near_hard_cap = Self::origin_send_log_near_hard_cap_locked(&state);
        drop(state);
        near_hard_cap
    }

    /// Convert a live or reconstructed reservation into the body that a newly
    /// recorded terminal durably retained.
    pub(crate) fn record_origin_terminal(&self, effect: &EffectRef, body_bytes: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::release_origin_reservation_locked(&mut state, effect);
        state.origin_send_log.recorded_body_bytes = state
            .origin_send_log
            .recorded_body_bytes
            .saturating_add(body_bytes);
        let near_hard_cap = Self::origin_send_log_near_hard_cap_locked(&state);
        if Self::origin_send_log_usage_locked(&state) >= state.origin_send_log.hard_cap_bytes {
            state.origin_send_log.drained = true;
        }
        drop(state);
        if near_hard_cap {
            self.compaction_capacity.notify_one();
        }
    }

    /// A terminal already existed, or was recorded without a body; remove only
    /// the reservation because its durable bytes were already mirrored.
    pub(crate) fn release_origin_reservation(&self, effect: &EffectRef) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::release_origin_reservation_locked(&mut state, effect);
    }

    /// Apply the logical release from a successful body-compaction transaction.
    fn release_compacted_origin_bodies(&self, released_body_bytes: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(remaining) = state
            .origin_send_log
            .recorded_body_bytes
            .checked_sub(released_body_bytes)
        else {
            // A stale or incomplete mirror must fail closed rather than make a
            // later admission underestimate retained bytes.
            state.origin_send_log.recorded_body_bytes = u64::MAX;
            state.origin_send_log.drained = true;
            return;
        };
        state.origin_send_log.recorded_body_bytes = remaining;
    }

    /// A completed capacity pass, including a zero-row pass, may clear the
    /// hysteresis latch once its in-memory usage is below the lower bound.
    fn finish_origin_capacity_compaction_pass(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.origin_send_log.drained
            && Self::origin_send_log_usage_locked(&state) < state.origin_send_log.recovery_bytes
        {
            state.origin_send_log.drained = false;
            drop(state);
            self.changed.notify_waiters();
        }
    }

    #[cfg(test)]
    fn configure_origin_send_log_capacity_for_test(
        &self,
        hard_cap_bytes: u64,
        recovery_bytes: u64,
        reservation_bytes: u64,
    ) {
        assert!(recovery_bytes < hard_cap_bytes);
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        state.origin_send_log = OriginSendLogCapacity {
            recorded_body_bytes: 0,
            restarted_reservations: HashMap::new(),
            drained: false,
            ready: true,
            reservation_bytes,
            hard_cap_bytes,
            recovery_bytes,
        };
    }

    /// Central mint path for mutation guards. Every issuance path passes the
    /// compaction fence so body reclamation can safely reject new obligations.
    fn mint_guard_locked(
        state: &mut PeerAdmissionState,
        generation: u64,
        provider_generation: Option<u64>,
        peer_ledger_epoch: Option<String>,
    ) -> Result<u64, MutationAdmissionError> {
        if !state.origin_send_log.ready {
            return Err(MutationAdmissionError::Busy);
        }
        let usage = Self::origin_send_log_usage_locked(state);
        if state.origin_send_log.drained || usage >= state.origin_send_log.hard_cap_bytes {
            state.origin_send_log.drained = true;
            return Err(MutationAdmissionError::Busy);
        }
        let proposed = state.origin_send_log.reservation_bytes;
        if usage
            .checked_add(proposed)
            .is_none_or(|total| total > state.origin_send_log.hard_cap_bytes)
        {
            return Err(MutationAdmissionError::Busy);
        }
        if state
            .compaction_active
            .iter()
            .any(|active_epoch| guard_matches_epoch(peer_ledger_epoch.as_deref(), active_epoch))
        {
            return Err(MutationAdmissionError::Busy);
        }
        #[cfg(test)]
        if state.test_force_mint_busy {
            return Err(MutationAdmissionError::Busy);
        }
        if let Some(epoch) = peer_ledger_epoch.as_deref() {
            state.compaction_epochs.insert(epoch.to_string());
        }
        let id = state.next_guard_id;
        state.next_guard_id = state.next_guard_id.wrapping_add(1);
        state.generations.entry(generation).or_default().committing += 1;
        state.guards.insert(
            id,
            GuardEntry {
                generation,
                provider_generation,
                effect: None,
                state: MutationGuardState::Committing,
                local_live: true,
                peer_ledger_epoch,
                origin_reservation_bytes: proposed,
            },
        );
        Ok(id)
    }

    /// Test-only mint with deliberate `None` epoch stamp.
    ///
    /// Production issuance always stamps SessionFacts via `begin_mutation`.
    /// A NULL epoch matches every quiescence scan (fail closed); tests that
    /// call this path rely on that behavior.
    #[cfg(test)]
    fn mint_guard(self: &Arc<Self>, generation: u64) -> MutationGuard {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        let id = Self::mint_guard_locked(&mut state, generation, None, None)
            .expect("test mint_guard must not hit compaction busy");
        MutationGuard {
            authority: Arc::clone(self),
            id,
        }
    }

    /// Whether guards matching one remote ledger epoch have no unsafe owner.
    ///
    /// This deliberately scans GuardEntry states rather than generation totals:
    /// a connection generation and a remote ledger epoch are independent axes.
    fn epoch_fully_quiescent_locked(state: &PeerAdmissionState, epoch: &str) -> bool {
        !state.guards.values().any(|entry| {
            guard_matches_epoch(entry.peer_ledger_epoch.as_deref(), epoch)
                && matches!(
                    entry.state,
                    MutationGuardState::Committing
                        | MutationGuardState::Armed
                        | MutationGuardState::HandedOff
                )
        })
    }

    /// Record an epoch seen in durable work so NULL-stamped test/recovery guards
    /// can trigger a recheck of every epoch they might have blocked.
    fn observe_compaction_epoch(&self, epoch: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.compaction_epochs.insert(epoch.to_string());
    }

    #[cfg(test)]
    fn pause_after_compaction_store(
        &self,
        entered: oneshot::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self
            .after_compaction_store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestCompactionPause { entered, release });
    }

    #[cfg(test)]
    fn wait_after_compaction_store(&self) {
        let pause = self
            .after_compaction_store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            let _ = pause.entered.send(());
            pause
                .release
                .recv()
                .expect("compaction test release channel dropped");
        }
    }

    /// Atomically prove an epoch quiescent and prevent a matching new guard from
    /// being minted until the returned RAII fence is dropped.
    fn try_begin_compaction(self: &Arc<Self>, epoch: &str) -> Option<CompactionFence> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.compaction_epochs.insert(epoch.to_string());
        if state.compaction_active.contains(epoch)
            || !Self::epoch_fully_quiescent_locked(&state, epoch)
        {
            return None;
        }
        state.compaction_active.insert(epoch.to_string());
        Some(CompactionFence {
            authority: Arc::clone(self),
            epoch: epoch.to_string(),
        })
    }

    /// Recheck only epochs affected by a completed obligation before waking the
    /// compactor. Notify coalesces repeated transitions while a batch is running.
    fn notify_compaction_if_quiescent_locked(
        state: &PeerAdmissionState,
        guard_epoch: Option<&str>,
    ) -> bool {
        match guard_epoch {
            Some(epoch) => Self::epoch_fully_quiescent_locked(state, epoch),
            None => state
                .compaction_epochs
                .iter()
                .any(|epoch| Self::epoch_fully_quiescent_locked(state, epoch)),
        }
    }

    async fn begin_mutation(
        self: &Arc<Self>,
        lane: Arc<Mutex<()>>,
        provider_generation: Option<u64>,
    ) -> Result<MutationAdmission, MutationAdmissionError> {
        loop {
            let (demand_generation, capacity) = {
                let _local_barrier = self.local_membership.admission_barrier();
                let local = self.local_membership.gate();
                let state = self.state.lock().expect("peer admission lock poisoned");
                if !local.allows_new {
                    return Err(MutationAdmissionError::Suspended);
                }
                if state.tombstoned {
                    return Err(MutationAdmissionError::Tombstoned);
                }
                if state.membership_latched {
                    return Err(MutationAdmissionError::Suspended);
                }
                (state.demand_generation, Arc::clone(&state.demand_capacity))
            };
            let permit = capacity
                .try_acquire_owned()
                .map_err(|_| MutationAdmissionError::Busy)?;
            loop {
                let notified = self.changed.notified();
                let ready = {
                    let _local_barrier = self.local_membership.admission_barrier();
                    let local = self.local_membership.gate();
                    let state = self.state.lock().expect("peer admission lock poisoned");
                    if !local.allows_new {
                        return Err(MutationAdmissionError::Suspended);
                    }
                    if state.tombstoned {
                        return Err(MutationAdmissionError::Tombstoned);
                    }
                    if state.membership_latched {
                        return Err(MutationAdmissionError::Suspended);
                    }
                    if state.demand_generation != demand_generation {
                        None
                    } else if matches!(state.gate, MutationGateState::Open) {
                        Some(true)
                    } else if state.session.is_none() {
                        return Err(MutationAdmissionError::Closed);
                    } else {
                        Some(false)
                    }
                };
                match ready {
                    None => break,
                    Some(false) => notified.await,
                    Some(true) => {
                        let lane_guard = Arc::clone(&lane).lock_owned().await;
                        let _local_barrier = self.local_membership.admission_barrier();
                        let local = self.local_membership.gate();
                        let mut state = self.state.lock().expect("peer admission lock poisoned");
                        let Some(session) = state.session.as_ref() else {
                            drop(state);
                            drop(lane_guard);
                            break;
                        };
                        if !local.allows_new
                            || state.tombstoned
                            || state.membership_latched
                            || state.demand_generation != demand_generation
                            || !matches!(state.gate, MutationGateState::Open)
                            || session.fence.is_cancelled()
                        {
                            drop(state);
                            drop(lane_guard);
                            break;
                        }
                        let generation = session.generation;
                        let facts = session.facts.clone();
                        let guard_id = match Self::mint_guard_locked(
                            &mut state,
                            generation,
                            provider_generation,
                            Some(facts.peer_ledger_epoch.clone()),
                        ) {
                            Ok(id) => id,
                            Err(error) => {
                                drop(state);
                                drop(lane_guard);
                                self.compaction_capacity.notify_one();
                                return Err(error);
                            }
                        };
                        let trigger_capacity = Self::origin_send_log_near_hard_cap_locked(&state);
                        let guard = MutationGuard {
                            authority: Arc::clone(self),
                            id: guard_id,
                        };
                        drop(state);
                        if trigger_capacity {
                            self.compaction_capacity.notify_one();
                        }
                        return Ok(MutationAdmission {
                            facts,
                            guard,
                            _capacity: permit,
                            _lane: lane_guard,
                        });
                    }
                }
            }
            drop(permit);
        }
    }

    fn fence_generation(&self, generation: u64, reason: &str) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        if state
            .session
            .as_ref()
            .is_some_and(|session| session.generation == generation)
        {
            Self::close_locked(&mut state, reason);
            let gate = state.gate.clone();
            drop(state);
            self.mirror_gate(&gate);
            self.changed.notify_waiters();
        }
    }

    #[allow(dead_code)]
    fn inbound_permit(
        self: &Arc<Self>,
        generation: u64,
        authority_generation: u64,
    ) -> Option<InboundAdmissionPermit> {
        self.inbound_permit_with_local_generation(
            generation,
            authority_generation,
            self.local_membership.generation(),
        )
    }

    fn inbound_permit_with_local_generation(
        self: &Arc<Self>,
        generation: u64,
        authority_generation: u64,
        local_membership_generation: u64,
    ) -> Option<InboundAdmissionPermit> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.state.lock().expect("peer admission lock poisoned");
        let session = state.session.as_ref()?;
        let snapshot = AuthoritySnapshot {
            effective_verified: Self::effective_verified_locked(&state),
            org_grant_exposure: state.org_grant_exposure.clone(),
            exposure_indeterminate: state.exposure_indeterminate,
            session_generation: session.generation,
            authority_generation: state.authority_generation,
            local_membership_generation: local.generation,
            exposure_provenance: state.exposure_provenance,
            exposure_generation: state.exposure_generation,
        };
        (state.authority_generation == authority_generation
            && local.allows_new
            && local.generation == local_membership_generation
            && !state.tombstoned
            && !state.membership_latched
            && !state.exposure_indeterminate
            && session.generation == generation
            && !session.fence.is_cancelled()
            && !state.tombstone_token.is_cancelled())
        .then(|| InboundAdmissionPermit {
            authority: Arc::downgrade(self),
            generation,
            snapshot,
        })
    }

    fn current_exact_session(&self, generation: u64) -> Option<ExactSession> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.state.lock().expect("peer admission lock poisoned");
        let session = state.session.as_ref()?;
        (local.allows_new
            && !state.tombstoned
            && !state.membership_latched
            && matches!(state.gate, MutationGateState::Open)
            && session.generation == generation
            && !session.fence.is_cancelled())
        .then(|| ExactSession {
            handle: session.handle.clone(),
            generation,
        })
    }

    fn pure_facts(&self) -> Option<SessionFacts> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.state.lock().expect("peer admission lock poisoned");
        let session = state.session.as_ref()?;
        (local.allows_new
            && !state.tombstoned
            && !state.membership_latched
            && !session.fence.is_cancelled())
        .then(|| session.facts.clone())
    }

    fn owns_recovery(&self, effect: &EffectRef) -> bool {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .guards
            .values()
            .any(|entry| {
                entry.state == MutationGuardState::HandedOff
                    && entry.effect.as_ref() == Some(effect)
            })
    }

    fn recovery_effects(&self) -> Vec<EffectRef> {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .guards
            .values()
            .filter(|entry| entry.state == MutationGuardState::HandedOff)
            .filter_map(|entry| entry.effect.clone())
            .collect()
    }

    fn resolve_recovery(&self, effect: &EffectRef) {
        let mut state = self.state.lock().expect("peer admission lock poisoned");
        let Some(id) = state.guards.iter().find_map(|(id, entry)| {
            (entry.state == MutationGuardState::HandedOff && entry.effect.as_ref() == Some(effect))
                .then_some(*id)
        }) else {
            return;
        };
        let generation = state.guards[&id].generation;
        let guard_epoch = state.guards[&id].peer_ledger_epoch.clone();
        let local_live = {
            let entry = state.guards.get_mut(&id).unwrap();
            entry.state = MutationGuardState::Disarmed;
            entry.origin_reservation_bytes = 0;
            entry.local_live
        };
        if let Some(obligations) = state.generations.get_mut(&generation) {
            obligations.recovery_owned -= 1;
        }
        if !local_live {
            state.guards.remove(&id);
        }
        Self::retire_generations(&mut state);
        let notify_compaction =
            Self::notify_compaction_if_quiescent_locked(&state, guard_epoch.as_deref());
        drop(state);
        self.changed.notify_waiters();
        if notify_compaction {
            self.compaction_quiescent.notify_one();
        }
    }

    #[allow(dead_code)]
    fn obligations_clear(&self) -> bool {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .generations
            .values()
            .all(|generation| {
                generation.committing == 0
                    && generation.armed == 0
                    && generation.recovery_owned == 0
            })
    }

    fn drain_quiescent(&self) -> bool {
        let state = self.state.lock().expect("peer admission lock poisoned");
        let origin_clear = state.generations.values().all(|generation| {
            generation.committing == 0 && generation.armed == 0 && generation.recovery_owned == 0
        });
        // Serving-side admitted-unsettled dispatches are not origin guards. They
        // run to their recorded terminal under ledger_dispatch_max; this count
        // only observes their completion and never cancels them.
        origin_clear && state.inbound_dispatches == 0
    }

    async fn wait_for_drain(&self, deadline: Instant) -> bool {
        loop {
            let notified = self.changed.notified();
            if self.drain_quiescent() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::select! {
                () = notified => {}
                () = sleep(deadline.saturating_duration_since(Instant::now())) => return false,
            }
        }
    }

    fn hard_fenced(&self) -> bool {
        self.state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstoned
    }

    /// Fence the current session only after the bounded drain wait. This is the
    /// deadline path's final authority action; it never force-cancels a ledger.
    fn fence_session(&self, reason: &str) {
        let state = self.state.lock().expect("peer admission lock poisoned");
        if let Some(session) = state.session.as_ref() {
            session.handle.fence();
            session.fence.cancel();
        }
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
        log::debug!("peer admission session fenced: {reason}");
    }

    /// Close only the mutation gate. The session remains alive so admitted
    /// serving dispatches can settle to terminals during the bounded drain.
    fn close_gate_locked(state: &mut PeerAdmissionState, reason: &str) {
        state.gate = MutationGateState::Closed(reason.to_string());
        let armed: Vec<(u64, u64)> = state
            .guards
            .iter()
            .filter_map(|(id, entry)| {
                (entry.state == MutationGuardState::Armed).then_some((*id, entry.generation))
            })
            .collect();
        for (id, generation_id) in armed {
            state.guards.get_mut(&id).unwrap().state = MutationGuardState::HandedOff;
            if let Some(generation) = state.generations.get_mut(&generation_id) {
                generation.armed -= 1;
                generation.recovery_owned += 1;
            }
        }
        state.gate_generation = state.gate_generation.wrapping_add(1);
        state.demand_generation = state.demand_generation.wrapping_add(1);
    }

    fn close_locked(state: &mut PeerAdmissionState, reason: &str) {
        Self::close_gate_locked(state, reason);
        if let Some(session) = state.session.as_ref() {
            session.handle.fence();
            session.fence.cancel();
            if let Some(generation) = state.generations.get_mut(&session.generation) {
                generation.minting = false;
            }
        }
    }

    fn retire_generations(state: &mut PeerAdmissionState) {
        let current = state.session_generation;
        state.generations.retain(|generation, obligations| {
            *generation == current
                || obligations.minting
                || obligations.committing != 0
                || obligations.armed != 0
                || obligations.recovery_owned != 0
        });
    }
}

/// Clears an epoch's in-memory compaction fence on every completion path.
struct CompactionFence {
    authority: Arc<PeerAdmission>,
    epoch: String,
}

impl Drop for CompactionFence {
    fn drop(&mut self) {
        let mut state = self
            .authority
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.compaction_active.remove(&self.epoch);
        drop(state);
        self.authority.changed.notify_waiters();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutationGuardState {
    Committing,
    Armed,
    HandedOff,
    Disarmed,
}

struct GuardEntry {
    generation: u64,
    provider_generation: Option<u64>,
    effect: Option<EffectRef>,
    state: MutationGuardState,
    local_live: bool,
    /// A minted Committing guard reserves this amount before its intent exists.
    origin_reservation_bytes: u64,
    /// Immutable peer ledger epoch stamped at mint from SessionFacts.
    /// `None` matches every epoch check (fail closed for quiescence scans).
    peer_ledger_epoch: Option<String>,
}

/// Whether a guard's stamped epoch participates in a scan for `target_epoch`.
///
/// An unstamped (`None`) guard matches every epoch so quiescence cannot
/// overlook an obligation whose epoch was never recorded.
fn guard_matches_epoch(guard_epoch: Option<&str>, target_epoch: &str) -> bool {
    match guard_epoch {
        None => true,
        Some(epoch) => epoch == target_epoch,
    }
}

struct HandlerPermit {
    authority: Arc<PeerAdmission>,
    provider_generation: u64,
    force_cancel: CancellationToken,
    facts: SessionFacts,
}

impl Drop for HandlerPermit {
    fn drop(&mut self) {
        let mut state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        if let Some(provider) = state.providers.get_mut(&self.provider_generation) {
            provider.accepted_futures = provider.accepted_futures.saturating_sub(1);
        }
        drop(state);
        self.authority.changed.notify_waiters();
    }
}

struct MutationAdmission {
    facts: SessionFacts,
    guard: MutationGuard,
    _capacity: tokio::sync::OwnedSemaphorePermit,
    _lane: tokio::sync::OwnedMutexGuard<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutationAdmissionError {
    Busy,
    Closed,
    Suspended,
    Tombstoned,
}

struct InboundAdmissionPermit {
    authority: Weak<PeerAdmission>,
    generation: u64,
    snapshot: AuthoritySnapshot,
}

pub(crate) struct InboundDispatchGuard {
    authority: Weak<PeerAdmission>,
}

impl InboundAdmissionPermit {
    fn admit_dispatch(&self) -> Option<InboundDispatchGuard> {
        let authority = self.authority.upgrade()?;
        let _local_barrier = authority.local_membership.admission_barrier();
        let local = authority.local_membership.gate();
        let mut state = authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        let admitted = state.authority_generation == self.snapshot.authority_generation
            && local.allows_new
            && local.generation == self.snapshot.local_membership_generation
            && !state.tombstoned
            && !state.membership_latched
            && !state.exposure_indeterminate
            && state.session.as_ref().is_some_and(|session| {
                session.generation == self.generation
                    && session.generation == self.snapshot.session_generation
                    && !session.fence.is_cancelled()
            })
            && !state.tombstone_token.is_cancelled();
        if !admitted {
            return None;
        }
        state.inbound_dispatches = state.inbound_dispatches.checked_add(1)?;
        Some(InboundDispatchGuard {
            authority: Arc::downgrade(&authority),
        })
    }
}

impl Drop for InboundDispatchGuard {
    fn drop(&mut self) {
        let Some(authority) = self.authority.upgrade() else {
            return;
        };
        let mut state = authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        state.inbound_dispatches = state.inbound_dispatches.saturating_sub(1);
        drop(state);
        authority.changed.notify_waiters();
    }
}

struct TransmitToken {
    handle: SessionHandle,
    generation: u64,
}

struct ExactSession {
    handle: SessionHandle,
    generation: u64,
}

impl ExactSession {
    async fn send(&self, frame: OutboundFrame) -> Result<(), SessionClosed> {
        log::trace!(
            "sending follow-up through peer session generation {}",
            self.generation
        );
        self.handle.send(frame).await
    }

    async fn set_watermark(self, watermark: EffectRef) -> Result<(), SessionClosed> {
        self.handle.set_watermark(watermark).await
    }
}

impl TransmitToken {
    async fn send(
        self,
        frame: OutboundFrame,
        deadline: Duration,
    ) -> Result<ExactSession, SessionClosed> {
        log::trace!(
            "transmitting through peer session generation {}",
            self.generation
        );
        tokio::time::timeout(deadline, self.handle.send(frame))
            .await
            .map_err(|_| SessionClosed)??;
        Ok(ExactSession {
            handle: self.handle,
            generation: self.generation,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransmitTokenError {
    GuardNotArmed,
    Tombstoned,
    SessionUnavailable,
    StaleGeneration,
    GateClosed,
    FenceCancelled,
}

impl TransmitTokenError {
    fn message(self) -> &'static str {
        match self {
            Self::GuardNotArmed => "mutation guard is not armed for transmission",
            Self::Tombstoned => "peer admission was revoked before transmission",
            Self::SessionUnavailable => "session disappeared before transmission",
            Self::StaleGeneration => "session changed before transmission",
            Self::GateClosed => "mutation gate closed before transmission",
            Self::FenceCancelled => "session was fenced before transmission",
        }
    }
}

struct MutationGuard {
    authority: Arc<PeerAdmission>,
    id: u64,
}

#[allow(dead_code)]
impl MutationGuard {
    fn transmit_token(&self) -> Result<TransmitToken, TransmitTokenError> {
        let _local_barrier = self.authority.local_membership.admission_barrier();
        let local = self.authority.local_membership.gate();
        let state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        let entry = state
            .guards
            .get(&self.id)
            .ok_or(TransmitTokenError::GuardNotArmed)?;
        if entry.state != MutationGuardState::Armed {
            return Err(TransmitTokenError::GuardNotArmed);
        }
        if !local.allows_new {
            return Err(TransmitTokenError::GateClosed);
        }
        if state.tombstoned {
            return Err(TransmitTokenError::Tombstoned);
        }
        let session = state
            .session
            .as_ref()
            .ok_or(TransmitTokenError::SessionUnavailable)?;
        if session.generation != entry.generation {
            return Err(TransmitTokenError::StaleGeneration);
        }
        if !matches!(state.gate, MutationGateState::Open) {
            return Err(TransmitTokenError::GateClosed);
        }
        if session.fence.is_cancelled() {
            return Err(TransmitTokenError::FenceCancelled);
        }
        // The authority lock is the transmit linearization point. Minting only
        // clones the exact handle and copies its generation stamp.
        Ok(TransmitToken {
            handle: session.handle.clone(),
            generation: entry.generation,
        })
    }

    fn generation(&self) -> u64 {
        self.authority
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .guards
            .get(&self.id)
            .expect("guard entry must remain authority-owned")
            .generation
    }

    fn set_effect(&mut self, effect: EffectRef) {
        let mut state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        let entry = state
            .guards
            .get_mut(&self.id)
            .expect("guard entry must remain authority-owned");
        debug_assert_eq!(entry.state, MutationGuardState::Committing);
        debug_assert!(entry.effect.is_none());
        entry.effect = Some(effect);
    }

    fn commit_succeeded(&mut self) -> bool {
        let mut state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        let (generation, effect, guard_state) = {
            let entry = state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned");
            (entry.generation, entry.effect.clone(), entry.state)
        };
        debug_assert_eq!(guard_state, MutationGuardState::Committing);
        debug_assert!(
            effect.is_some(),
            "intent completion requires an effect identity"
        );
        let current = state.session.as_ref().is_some_and(|session| {
            session.generation == generation && !session.fence.is_cancelled()
        }) && matches!(state.gate, MutationGateState::Open);
        let obligations = state
            .generations
            .get_mut(&generation)
            .expect("guard generation must remain tracked");
        obligations.committing -= 1;
        if current {
            obligations.armed += 1;
            state.guards.get_mut(&self.id).unwrap().state = MutationGuardState::Armed;
            true
        } else {
            obligations.recovery_owned += 1;
            state.guards.get_mut(&self.id).unwrap().state = MutationGuardState::HandedOff;
            PeerAdmission::close_locked(&mut state, "intent committed on a stale session");
            false
        }
    }

    fn commit_failed(&mut self) {
        let mut state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        let (generation, guard_state, guard_epoch) = {
            let entry = state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned");
            (
                entry.generation,
                entry.state,
                entry.peer_ledger_epoch.clone(),
            )
        };
        if guard_state != MutationGuardState::Committing {
            return;
        }
        state
            .generations
            .get_mut(&generation)
            .expect("guard generation must remain tracked")
            .committing -= 1;
        let entry = state.guards.get_mut(&self.id).unwrap();
        entry.state = MutationGuardState::Disarmed;
        entry.origin_reservation_bytes = 0;
        PeerAdmission::retire_generations(&mut state);
        let notify_compaction =
            PeerAdmission::notify_compaction_if_quiescent_locked(&state, guard_epoch.as_deref());
        drop(state);
        if notify_compaction {
            self.authority.compaction_quiescent.notify_one();
        }
    }

    fn handoff(&mut self, reason: &str) {
        let mut state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        let (generation, effect, guard_state, guard_epoch) = {
            let entry = state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned");
            (
                entry.generation,
                entry.effect.clone(),
                entry.state,
                entry.peer_ledger_epoch.clone(),
            )
        };
        match guard_state {
            MutationGuardState::Committing if effect.is_none() => {
                state
                    .generations
                    .get_mut(&generation)
                    .expect("guard generation must remain tracked")
                    .committing -= 1;
                let entry = state.guards.get_mut(&self.id).unwrap();
                entry.state = MutationGuardState::Disarmed;
                entry.origin_reservation_bytes = 0;
                PeerAdmission::retire_generations(&mut state);
                let notify_compaction = PeerAdmission::notify_compaction_if_quiescent_locked(
                    &state,
                    guard_epoch.as_deref(),
                );
                drop(state);
                if notify_compaction {
                    self.authority.compaction_quiescent.notify_one();
                }
                return;
            }
            MutationGuardState::Committing => {
                let obligations = state
                    .generations
                    .get_mut(&generation)
                    .expect("guard generation must remain tracked");
                obligations.committing -= 1;
                obligations.recovery_owned += 1;
            }
            MutationGuardState::Armed => {
                let obligations = state
                    .generations
                    .get_mut(&generation)
                    .expect("guard generation must remain tracked");
                obligations.armed -= 1;
                obligations.recovery_owned += 1;
            }
            MutationGuardState::HandedOff | MutationGuardState::Disarmed => return,
        }
        state.guards.get_mut(&self.id).unwrap().state = MutationGuardState::HandedOff;
        PeerAdmission::close_locked(&mut state, reason);
        let gate = state.gate.clone();
        drop(state);
        self.authority.mirror_gate(&gate);
        self.authority.changed.notify_waiters();
    }

    fn accept_recovery_settlement(&mut self) {
        let state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        debug_assert_eq!(
            state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned")
                .state,
            MutationGuardState::Disarmed,
            "recovery must disarm authority ownership before delivery"
        );
    }

    fn disarm(&mut self) {
        let mut state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        let (generation, guard_state, guard_epoch) = {
            let entry = state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned");
            (
                entry.generation,
                entry.state,
                entry.peer_ledger_epoch.clone(),
            )
        };
        match guard_state {
            MutationGuardState::Armed => {
                state
                    .generations
                    .get_mut(&generation)
                    .expect("guard generation must remain tracked")
                    .armed -= 1;
            }
            MutationGuardState::HandedOff => {
                state
                    .generations
                    .get_mut(&generation)
                    .expect("guard generation must remain tracked")
                    .recovery_owned -= 1;
            }
            MutationGuardState::Disarmed => return,
            MutationGuardState::Committing => {
                panic!("cannot disarm a guard before intent completion")
            }
        }
        state.guards.get_mut(&self.id).unwrap().state = MutationGuardState::Disarmed;
        PeerAdmission::retire_generations(&mut state);
        let notify_compaction =
            PeerAdmission::notify_compaction_if_quiescent_locked(&state, guard_epoch.as_deref());
        drop(state);
        if notify_compaction {
            self.authority.compaction_quiescent.notify_one();
        }
    }
}

impl Drop for MutationGuard {
    fn drop(&mut self) {
        let guard_state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .guards
            .get(&self.id)
            .map(|entry| entry.state);
        match guard_state {
            Some(MutationGuardState::Committing) => {
                self.handoff("mutation task ended during intent commit");
            }
            Some(MutationGuardState::Armed) => {
                self.handoff("mutation task ended before durable settlement");
            }
            Some(MutationGuardState::HandedOff) => {
                let has_effect = self
                    .authority
                    .state
                    .lock()
                    .expect("peer admission lock poisoned")
                    .guards
                    .get(&self.id)
                    .is_some_and(|entry| entry.effect.is_some());
                if !has_effect {
                    self.disarm();
                }
            }
            Some(MutationGuardState::Disarmed) | None => {}
        }
        let mut state = self
            .authority
            .state
            .lock()
            .expect("peer admission lock poisoned");
        let remove = if let Some(entry) = state.guards.get_mut(&self.id) {
            entry.local_live = false;
            entry.state == MutationGuardState::Disarmed
        } else {
            false
        };
        if remove {
            state.guards.remove(&self.id);
        }
    }
}

struct ProviderSetSlotGuard<'a> {
    slot: &'a StdMutex<Option<ProviderSet>>,
    providers: Option<ProviderSet>,
}

impl<'a> ProviderSetSlotGuard<'a> {
    fn take(slot: &'a StdMutex<Option<ProviderSet>>) -> Self {
        let providers = slot
            .lock()
            .expect("provider set lock poisoned")
            .take()
            .expect("provider set missing during serialized operation");
        Self {
            slot,
            providers: Some(providers),
        }
    }

    fn providers_mut(&mut self) -> &mut ProviderSet {
        self.providers
            .as_mut()
            .expect("provider set guard already committed")
    }

    fn commit(mut self) {
        self.restore();
    }

    fn restore(&mut self) {
        let Some(providers) = self.providers.take() else {
            return;
        };
        *self.slot.lock().expect("provider set lock poisoned") = Some(providers);
    }
}

impl Drop for ProviderSetSlotGuard<'_> {
    fn drop(&mut self) {
        self.restore();
    }
}

struct PeerLink {
    peer_fp: String,
    session: PeerLinkHandle,
    admission: Arc<PeerAdmission>,
    execution_budget: Arc<ExecutionBudget>,
    pure_dedup: Arc<PureDedupTracker>,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    pending_status: PendingStatusQueries,
    providers: StdMutex<Option<ProviderSet>>,
    catalog_processing: Arc<Mutex<()>>,
    catalog_parse_permits: Arc<Semaphore>,
    recovery_lock: Arc<Mutex<()>>,
}

impl PeerLink {
    fn new(runtime: &PeerRuntime) -> Self {
        let peer_fp = runtime.peer.public_key.fingerprint();
        let session = PeerLinkHandle::new();
        let admission = Arc::clone(&runtime.admission);
        let execution_budget = ExecutionBudget::new(runtime.peer.max_in_flight as usize);
        let pure_dedup = PureDedupTracker::new();
        let outbound = Arc::new(Mutex::new(HashMap::new()));
        let providers = ProviderSet::new(
            Arc::clone(&runtime.shared),
            runtime.peer.public_key.fingerprint(),
            session.clone(),
            Arc::clone(&admission),
            Arc::clone(&outbound),
            Arc::clone(&runtime.mutating_lane),
            runtime.peer.as_ref(),
        );
        Self {
            peer_fp,
            session,
            admission,
            execution_budget,
            pure_dedup,
            outbound,
            pending_status: pending_status_queries(),
            providers: StdMutex::new(Some(providers)),
            catalog_processing: Arc::new(Mutex::new(())),
            catalog_parse_permits: Arc::clone(&runtime.shared.catalog_parse_permits),
            recovery_lock: Arc::new(Mutex::new(())),
        }
    }

    fn recovery_owner(&self) -> RecoveryOwner {
        RecoveryOwner {
            peer_fp: self.peer_fp.clone(),
            admission: Arc::clone(&self.admission),
            outbound: Arc::clone(&self.outbound),
        }
    }

    async fn activate_session(&self, generation: u64, max_in_flight: usize) -> bool {
        self.admission.final_install(
            generation,
            &self.session,
            &self.execution_budget,
            max_in_flight,
        )
    }

    fn enter_dormant(&self, deadline: Instant, queue_capacity: usize) -> Arc<DormantDemandGate> {
        self.admission.close("peer entered dormant state");
        self.session.enter_dormant(deadline, queue_capacity)
    }

    #[cfg(test)]
    fn with_provider_set(&self, apply: impl FnOnce(&ProviderSet)) {
        let providers = self.providers.lock().expect("provider set lock poisoned");
        apply(
            providers
                .as_ref()
                .expect("provider set missing before test configuration"),
        );
    }

    #[cfg(test)]
    fn set_provider_attachment_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        self.with_provider_set(|providers| {
            *providers
                .after_provider_attached
                .lock()
                .expect("provider attachment hook lock poisoned") =
                Some(TestStageWait { entered, release });
        });
    }

    #[cfg(test)]
    fn set_provider_drain_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        self.with_provider_set(|providers| {
            *providers
                .after_provider_drain_started
                .lock()
                .expect("provider drain hook lock poisoned") =
                Some(TestStageWait { entered, release });
        });
    }

    #[cfg(test)]
    fn enable_fake_provider_spawn(&self) {
        self.with_provider_set(|providers| {
            providers
                .fake_provider_spawn
                .store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }

    #[cfg(test)]
    fn provider_registration_attempts(&self) -> usize {
        let mut attempts = 0;
        self.with_provider_set(|providers| {
            attempts = providers
                .registration_attempts
                .load(std::sync::atomic::Ordering::Relaxed);
        });
        attempts
    }

    async fn process_catalog(&self, generation: u64, body: &[u8]) -> Result<(), String> {
        let _peer_parse = self.catalog_processing.lock().await;
        // Bound peak catalog-DOM memory across ALL peers: the parse+validate
        // (the ~1 MiB DOM allocation) runs under a process-wide permit, so no
        // matter how many peers refresh at once, at most CATALOG_PARSE_CONCURRENCY
        // snapshots are materialized simultaneously. The permit is scoped to the
        // memory-heavy parse only and released BEFORE provider reconciliation, so
        // a slow provider spawn never holds a global parse permit.
        let modules = {
            let _parse_permit = self
                .catalog_parse_permits
                .acquire()
                .await
                .map_err(|_| "catalog parse limiter closed".to_string())?;
            let modules = translate_snapshot(body).map_err(|error| error.to_string())?;
            validate_class_a(&modules).map_err(|error| error.to_string())?;
            modules
        };
        self.reconcile_providers(generation, modules).await;
        Ok(())
    }

    async fn reconcile_providers(&self, generation: u64, modules: Vec<RemoteModule>) {
        let mut providers = ProviderSetSlotGuard::take(&self.providers);
        providers
            .providers_mut()
            .reconcile(generation, modules)
            .await;
        providers.commit();
    }

    async fn teardown_providers(&self) {
        let mut providers = ProviderSetSlotGuard::take(&self.providers);
        providers.providers_mut().teardown_all().await;
        providers.commit();
    }

    async fn invalidate_roster(&self, entry: RosterEntry) {
        let mut providers = ProviderSetSlotGuard::take(&self.providers);
        providers.providers_mut().invalidate_roster(entry).await;
        providers.commit();
    }

    async fn teardown_reachable_close(&self) {
        self.admission.down("peer session closed");
        self.session.clear();
        let mut pending = self.outbound.lock().await;
        let effects = std::mem::take(&mut *pending);
        for (effect_ref, effect) in effects {
            if effect.mutating {
                pending.insert(effect_ref, effect);
            } else {
                let _ = effect
                    .reply
                    .send(OutboundReply::LocalError(subc_protocol::ErrorBody {
                        code: "fed_partition".to_string(),
                        message: "session to origin peer lost before terminal".to_string(),
                    }));
            }
        }
        drop(pending);
        self.pending_status.lock().await.clear();
        self.teardown_providers().await;
    }
}

struct ConnectionManager {
    runtime: PeerRuntime,
    link: Arc<PeerLink>,
    backoff: Duration,
    live_offers: Vec<LiveOffer>,
    winning_transport: Option<CandidateSource>,
    has_connected_before: bool,
    withdrawn: bool,
    #[cfg(test)]
    before_hello: StdMutex<Option<TestStageWait>>,
    #[cfg(test)]
    before_recovery: StdMutex<Option<TestStageWait>>,
    #[cfg(test)]
    relay_grant_attempt: StdMutex<Option<TestRelayGrantAttempt>>,
}

fn link_has_live_session_without_manager_owner(
    active: &Option<ActivePeerSession>,
    link: &PeerLinkHandle,
) -> bool {
    active.is_none() && link.current().is_some()
}

const DIRECT_CANDIDATE_BUDGET: Duration = Duration::from_secs(2);
const TOMBSTONED_BACKOFF: Duration = Duration::from_secs(30);
const DUPLICATE_SESSION_BYE: &str = "fed_duplicate_session";
const SHUTDOWN_BYE: &str = "fed_shutdown";
const TOMBSTONE_BYE: &str = "fed_tombstoned";
const ROSTER_SUSPENDED_BYE: &str = "fed_suspended";

impl ConnectionManager {
    fn new(runtime: PeerRuntime) -> Self {
        let link = Arc::new(PeerLink::new(&runtime));
        Self {
            runtime,
            link,
            backoff: DIAL_BACKOFF_INITIAL,
            live_offers: Vec::new(),
            winning_transport: None,
            has_connected_before: false,
            withdrawn: false,
            #[cfg(test)]
            before_hello: StdMutex::new(None),
            #[cfg(test)]
            before_recovery: StdMutex::new(None),
            #[cfg(test)]
            relay_grant_attempt: StdMutex::new(None),
        }
    }

    #[cfg(test)]
    fn set_before_hello_wait(&self, entered: oneshot::Sender<()>, release: oneshot::Receiver<()>) {
        *self
            .before_hello
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestStageWait { entered, release });
    }

    #[cfg(test)]
    async fn wait_before_hello(&self) {
        let wait = self
            .before_hello
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    #[cfg(test)]
    fn set_before_recovery_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        *self
            .before_recovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestStageWait { entered, release });
    }

    #[cfg(test)]
    async fn wait_before_recovery(&self) {
        let wait = self
            .before_recovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    #[cfg(test)]
    fn set_relay_grant_attempt(
        &self,
        entered: oneshot::Sender<()>,
        result: oneshot::Receiver<Option<RawConnection>>,
    ) {
        *self
            .relay_grant_attempt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestRelayGrantAttempt { entered, result });
    }

    #[cfg(test)]
    async fn take_test_relay_grant_attempt(&self) -> Option<Option<RawConnection>> {
        let attempt = self
            .relay_grant_attempt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()?;
        let _ = attempt.entered.send(());
        Some(attempt.result.await.unwrap_or(None))
    }

    async fn run(mut self) {
        let mut active: Option<ActivePeerSession> = None;
        let mut dormant: Option<DormantPeerState> = None;
        loop {
            self.drain_control(&mut active, &mut dormant).await;
            if self.runtime.shared.shutdown.is_cancelled() {
                self.close_active_for_shutdown(active, dormant).await;
                return;
            }
            if self.withdrawn {
                return;
            }

            let peer = self.peer();
            let peer_name = peer.name.clone();
            if Self::is_tombstoned(&self.runtime.shared.store, peer, &self.runtime.admission) {
                self.close_active_for_tombstone(&mut active, &mut dormant)
                    .await;
                self.runtime
                    .shared
                    .health
                    .set(&peer_name, "closed:tombstoned");
                tokio::select! {
                    () = sleep(TOMBSTONED_BACKOFF) => {},
                    () = self.runtime.shared.shutdown.cancelled() => {
                        self.close_active_for_shutdown(active, dormant).await;
                        return;
                    }
                }
                continue;
            }

            if PeerAdmission::membership_refused_with_store(
                &self.runtime.shared.store,
                peer,
                &self.runtime.admission,
            ) {
                self.close_active_for_roster(&mut active, &mut dormant)
                    .await;
                self.runtime
                    .shared
                    .health
                    .set(&peer_name, FED_SUSPENDED_BYE);
                tokio::select! {
                    () = sleep(TOMBSTONED_BACKOFF) => {}
                    () = self.runtime.shared.shutdown.cancelled() => {
                        self.close_active_for_shutdown(active, dormant).await;
                        return;
                    }
                }
                continue;
            }

            if let Some(state) = dormant.take() {
                match self.run_dormant_turn(state).await {
                    DormantTransition::Remain(state) => dormant = Some(state),
                    DormantTransition::Promoted(session) => {
                        self.install_active_session(&mut active, session)
                    }
                    DormantTransition::Cleared => {}
                    DormantTransition::Shutdown => return,
                }
                continue;
            }

            if active.is_none() {
                // If `active` is still `None` here, the earlier code did not
                // reuse a dormant session. When the retry/backoff logic below
                // later grants relay access, this path will create a fresh
                // active session instead of reactivating the old one.
                debug_assert!(
                    dormant.is_none(),
                    "dormant state must be handled before active acquisition"
                );
                // After activation, the manager must either continue holding
                // the active session or explicitly move it into the dormant slot
                // before proceeding. If `PeerLink` still has a live session
                // handle while the manager has no owner, the old session was not
                // released correctly, which can lead to opening the same relay
                // path twice.
                if link_has_live_session_without_manager_owner(&active, &self.link.session) {
                    log::error!(
                        "ConnectionManager active slot is empty for peer {} but PeerLink still holds a live session handle; manager/session ownership is inconsistent and can cause duplicate relay dials",
                        peer_name
                    );
                }
                let candidates =
                    CandidateSet::refresh(&self.runtime.shared, peer, &self.live_offers);
                let raw = match self.next_connection(&candidates).await {
                    DialAttempt::Connected(raw) => *raw,
                    DialAttempt::Retry | DialAttempt::Shutdown => continue,
                    DialAttempt::Backoff => {
                        let Some(raw) = self.sleep_after_failed_dial().await else {
                            continue;
                        };
                        raw
                    }
                };
                let Some(prepared) = self.prepare_session(raw).await else {
                    continue;
                };
                self.admit_prepared(&mut active, prepared).await;
                continue;
            }

            let current = active.as_mut().expect("active checked above");
            let current_carrier = current.carrier;
            let current_negotiated = current.negotiated.clone();
            match wait_active_event(
                current,
                &mut self.runtime.accepted_rx,
                &mut self.runtime.control_rx,
                &self.runtime.shared.shutdown,
            )
            .await
            {
                ActiveEvent::SessionClosed(reason) => {
                    log::info!(
                        "session with {} ({:?}) closed: {reason:?}",
                        self.peer().name,
                        current_carrier
                    );
                    self.take_active_session(&mut active);
                    if self.after_session_close(&reason, current_carrier).await
                        == SessionCloseClass::Dormant
                    {
                        dormant = Some(self.enter_dormant(current_negotiated));
                    }
                }
                ActiveEvent::Accepted(stream, noise) => {
                    if let Some(prepared) = self
                        .prepare_session(RawConnection {
                            stream,
                            noise,
                            local_attempt_id: None,
                            source: CandidateSource::StaticProfile,
                            carrier: CarrierKind::Tcp,
                        })
                        .await
                    {
                        self.admit_prepared(&mut active, prepared).await;
                    }
                }
                ActiveEvent::AcceptedClosed => {
                    self.link
                        .admission
                        .close("accepted connection channel closed");
                    if let Some(active_session) = self.take_active_session(&mut active) {
                        let carrier = active_session.carrier;
                        let _ = active_session.handle.bye(SHUTDOWN_BYE).await;
                        let reason = active_session.task.await.unwrap_or_else(|error| {
                            CloseReason::Transport {
                                what: format!("session task failed: {error}"),
                            }
                        });
                        self.after_session_close(&reason, carrier).await;
                    }
                }
                ActiveEvent::Control(command) => {
                    self.apply_control(command, &mut active, &mut dormant).await;
                }
                ActiveEvent::ControlClosed => {}
                ActiveEvent::Shutdown => {
                    self.close_active_for_shutdown(active, dormant).await;
                    return;
                }
            }
        }
    }

    fn peer(&self) -> &Peer {
        &self.runtime.peer
    }

    fn is_tombstoned(store: &FedStore, peer: &Peer, admission: &PeerAdmission) -> bool {
        if admission.is_tombstoned() {
            return true;
        }
        match store.rdv_is_tombstoned(peer.public_key) {
            Ok(tombstoned) => tombstoned,
            Err(e) => {
                log::error!("tombstone lookup for {} failed: {e}", peer.name);
                // Fail closed: a lookup error must never admit a possibly-revoked peer.
                true
            }
        }
    }

    fn dial_admitted(store: &FedStore, peer: PublicKey, admission: &PeerAdmission) -> bool {
        if !admission.new_session_allowed() || admission.is_tombstoned() {
            return false;
        }
        match store.rdv_is_tombstoned(peer) {
            Ok(false) => {}
            Ok(true) => return false,
            Err(error) => {
                log::error!(
                    "tombstone lookup before dial for {} failed: {error}",
                    peer.fingerprint()
                );
                return false;
            }
        }
        // The in-memory admission authority is the roster effective_verified
        // check used by every peer-loop boundary. The durable read above adds
        // the second, independent tombstone axis without holding a lock across
        // the subsequent network await.
        true
    }

    fn enter_dormant(&self, negotiated: NegotiatedSession) -> DormantPeerState {
        let now = Instant::now();
        let deadline = now + Duration::from_millis(self.peer().reconnect_grace_ms);
        let queue_capacity = usize::try_from(negotiated.peer_max_in_flight)
            .unwrap_or(usize::MAX)
            .max(1);
        let demand_gate = self.link.enter_dormant(deadline, queue_capacity);
        self.runtime
            .shared
            .health
            .set_dormant(&self.peer().name, deadline);
        DormantPeerState {
            since: now,
            deadline,
            negotiated,
            demand_gate,
        }
    }

    async fn run_dormant_turn(&mut self, dormant: DormantPeerState) -> DormantTransition {
        if !self.runtime.admission.new_session_allowed() {
            self.partition_dormant("membership or assertion freshness refused promotion")
                .await;
            return DormantTransition::Remain(dormant);
        }
        log::trace!(
            "peer {} has been dormant for {:?} on incarnation {}",
            self.peer().name,
            dormant.since.elapsed(),
            dormant.negotiated.peer_incarnation
        );
        self.runtime
            .shared
            .health
            .set_dormant(&self.peer().name, dormant.deadline);
        if Instant::now() >= dormant.deadline {
            self.partition_dormant("dormant reconnect grace elapsed")
                .await;
            return DormantTransition::Cleared;
        }

        let candidates =
            CandidateSet::refresh(&self.runtime.shared, self.peer(), &self.live_offers);
        let dialable = self.dialable_candidates(&candidates);
        if dialable.is_empty() {
            return self.wait_dormant_without_candidates(dormant).await;
        }

        let peer = self.peer();
        let peer_name = peer.name.clone();
        let peer_key = peer.public_key;
        let keypair = Arc::clone(&self.runtime.shared.keypair);
        let relay_control = self.runtime.shared.relay_control.clone();
        let raw = tokio::select! {
            dialed = Self::dial_candidates_with(
                keypair,
                Arc::clone(&self.runtime.shared.store),
                peer_key,
                peer_name,
                &dialable,
                relay_control,
                Arc::clone(&self.runtime.admission),
            ) => {
                match dialed {
                    Some(raw) => raw,
                    None => return self.sleep_dormant_after_failed_dial(dormant).await,
                }
            }
            accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                match accepted {
                    Some((stream, noise)) => RawConnection {
                        stream,
                        noise,
                        local_attempt_id: None,
                        source: CandidateSource::StaticProfile,
                        carrier: CarrierKind::Tcp,
                    },
                    None => return DormantTransition::Remain(dormant),
                }
            }
            command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                return match command {
                    Some(command) => self.apply_control_to_dormant(command, dormant).await,
                    None => DormantTransition::Remain(dormant),
                };
            }
            () = dormant.demand_gate.notified() => {
                self.backoff = DIAL_BACKOFF_INITIAL;
                return DormantTransition::Remain(dormant);
            }
            () = sleep(dormant.deadline.saturating_duration_since(Instant::now())) => {
                self.partition_dormant("dormant reconnect grace elapsed").await;
                return DormantTransition::Cleared;
            }
            () = self.runtime.shared.shutdown.cancelled() => {
                self.link.teardown_reachable_close().await;
                return DormantTransition::Shutdown;
            }
        };

        self.prepare_and_promote_dormant(dormant, raw).await
    }

    async fn wait_dormant_without_candidates(
        &mut self,
        dormant: DormantPeerState,
    ) -> DormantTransition {
        tokio::select! {
            accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                match accepted {
                    Some((stream, noise)) => {
                        let raw = RawConnection {
                            stream,
                            noise,
                            local_attempt_id: None,
                            source: CandidateSource::StaticProfile,
                            carrier: CarrierKind::Tcp,
                        };
                        self.prepare_and_promote_dormant(dormant, raw).await
                    }
                    None => DormantTransition::Remain(dormant),
                }
            }
            command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                match command {
                    Some(command) => self.apply_control_to_dormant(command, dormant).await,
                    None => DormantTransition::Remain(dormant),
                }
            }
            () = dormant.demand_gate.notified() => {
                self.backoff = DIAL_BACKOFF_INITIAL;
                DormantTransition::Remain(dormant)
            }
            () = sleep(dormant.deadline.saturating_duration_since(Instant::now())) => {
                self.partition_dormant("dormant reconnect grace elapsed").await;
                DormantTransition::Cleared
            }
            () = self.runtime.shared.shutdown.cancelled() => {
                self.link.teardown_reachable_close().await;
                DormantTransition::Shutdown
            }
        }
    }

    async fn sleep_dormant_after_failed_dial(
        &mut self,
        dormant: DormantPeerState,
    ) -> DormantTransition {
        let jitter = 1.0 + (rand_f64() - 0.5) * 0.4;
        let wait = self.backoff.mul_f64(jitter);
        self.backoff = (self.backoff * 2).min(DIAL_BACKOFF_CAP);
        let wait = wait.min(dormant.deadline.saturating_duration_since(Instant::now()));
        tokio::select! {
            () = sleep(wait) => DormantTransition::Remain(dormant),
            accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                match accepted {
                    Some((stream, noise)) => {
                        let raw = RawConnection {
                            stream,
                            noise,
                            local_attempt_id: None,
                            source: CandidateSource::StaticProfile,
                            carrier: CarrierKind::Tcp,
                        };
                        self.prepare_and_promote_dormant(dormant, raw).await
                    }
                    None => DormantTransition::Remain(dormant),
                }
            }
            command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                match command {
                    Some(command) => self.apply_control_to_dormant(command, dormant).await,
                    None => DormantTransition::Remain(dormant),
                }
            }
            () = dormant.demand_gate.notified() => {
                self.backoff = DIAL_BACKOFF_INITIAL;
                DormantTransition::Remain(dormant)
            }
            () = self.runtime.shared.shutdown.cancelled() => {
                self.link.teardown_reachable_close().await;
                DormantTransition::Shutdown
            }
        }
    }

    async fn prepare_and_promote_dormant(
        &mut self,
        dormant: DormantPeerState,
        raw: RawConnection,
    ) -> DormantTransition {
        if !self.runtime.admission.new_session_allowed() {
            self.partition_dormant("membership or assertion freshness refused promotion")
                .await;
            return DormantTransition::Remain(dormant);
        }
        let prepared =
            match tokio::time::timeout_at(dormant.deadline.into(), self.prepare_session(raw)).await
            {
                Ok(Some(prepared)) => prepared,
                Ok(None) if Instant::now() < dormant.deadline => {
                    return DormantTransition::Remain(dormant);
                }
                Ok(None) | Err(_) => {
                    self.partition_dormant("dormant reconnect grace elapsed")
                        .await;
                    return DormantTransition::Cleared;
                }
            };
        self.promote_dormant(dormant, prepared).await
    }

    async fn promote_dormant(
        &mut self,
        dormant: DormantPeerState,
        prepared: PreparedSession,
    ) -> DormantTransition {
        if Instant::now() >= dormant.deadline {
            self.partition_dormant("dormant reconnect grace elapsed")
                .await;
            return DormantTransition::Cleared;
        }

        match dormant_reconnect_recovery_mode(
            &dormant.negotiated.peer_ledger_epoch,
            &prepared.negotiated,
        ) {
            ActivationRecovery::SynchronousDormant => {
                let active = self
                    .activate_prepared_with_recovery(
                        prepared,
                        ActivationRecovery::SynchronousDormant,
                        Some(dormant.deadline),
                    )
                    .await;
                if Instant::now() >= dormant.deadline {
                    if let Some(active) = active {
                        active.task.abort();
                        let _ = active.task.await;
                    }
                    self.partition_dormant("dormant reconnect grace elapsed")
                        .await;
                    DormantTransition::Cleared
                } else {
                    match active {
                        Some(active) => DormantTransition::Promoted(active),
                        None => DormantTransition::Remain(dormant),
                    }
                }
            }
            ActivationRecovery::SynchronousReconnect => {
                log::warn!(
                    "peer {} changed ledger epoch during dormant reconnect; settling old rows before activation",
                    self.peer().name
                );
                self.link.teardown_reachable_close().await;
                let active = self
                    .activate_prepared_with_recovery(
                        prepared,
                        ActivationRecovery::SynchronousReconnect,
                        Some(dormant.deadline),
                    )
                    .await;
                if Instant::now() >= dormant.deadline {
                    if let Some(active) = active {
                        active.task.abort();
                        let _ = active.task.await;
                    }
                    self.partition_dormant("dormant reconnect grace elapsed")
                        .await;
                    DormantTransition::Cleared
                } else {
                    match active {
                        Some(active) => DormantTransition::Promoted(active),
                        None => DormantTransition::Cleared,
                    }
                }
            }
            ActivationRecovery::Background => {
                unreachable!("dormant reconnects always use synchronous recovery")
            }
        }
    }

    async fn apply_control_to_dormant(
        &mut self,
        command: PeerControl,
        dormant: DormantPeerState,
    ) -> DormantTransition {
        let mut active = None;
        let mut dormant = Some(dormant);
        self.apply_control(command, &mut active, &mut dormant).await;
        if let Some(active) = active {
            DormantTransition::Promoted(active)
        } else if let Some(dormant) = dormant {
            DormantTransition::Remain(dormant)
        } else {
            DormantTransition::Cleared
        }
    }

    async fn partition_dormant(&self, detail: &str) {
        log::warn!("peer {} left dormant: {detail}", self.peer().name);
        self.link.teardown_reachable_close().await;
        self.runtime
            .shared
            .health
            .set(&self.peer().name, "closed:dormant_grace_elapsed");
    }

    /// True when this device is the lower-pubkey (preferred) initiator, which is
    /// the only side allowed to OPEN a relay pipe (design v2.1 §5.4). Direct
    /// public/LAN dialing is not gated by this — see `dial_permitted`.
    fn may_initiate_relay(&self, peer: &Peer) -> bool {
        lower_pubkey_initiates(self.runtime.shared.keypair.public(), peer.public_key)
    }

    fn dialable_candidates(&self, set: &CandidateSet) -> Vec<DirectCandidate> {
        filter_dialable_candidates(
            set,
            self.may_initiate_relay(self.peer()),
            self.winning_transport,
        )
    }

    async fn next_connection(&mut self, set: &CandidateSet) -> DialAttempt {
        let candidates = self.dialable_candidates(set);
        let peer = self.peer();
        let peer_name = peer.name.clone();
        let peer_key = peer.public_key;
        if candidates.is_empty() {
            self.runtime.shared.health.set(&peer_name, "awaiting_dial");
            loop {
                tokio::select! {
                    accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                        let Some((stream, noise)) = accepted else {
                            continue;
                        };
                        return DialAttempt::Connected(Box::new(RawConnection {
                            stream,
                            noise,
                            local_attempt_id: None,
                            source: CandidateSource::StaticProfile,
                            carrier: CarrierKind::Tcp,
                        }));
                    }
                    command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                        let Some(command) = command else {
                            continue;
                        };
                        return self.handle_dial_control(command).await;
                    }
                    () = self.runtime.shared.shutdown.cancelled() => {
                        return DialAttempt::Shutdown;
                    }
                }
            }
        }

        self.runtime.shared.health.set(&peer_name, "dialing");
        let keypair = Arc::clone(&self.runtime.shared.keypair);
        let relay_control = self.runtime.shared.relay_control.clone();
        tokio::select! {
            dialed = Self::dial_candidates_with(
                keypair,
                Arc::clone(&self.runtime.shared.store),
                peer_key,
                peer_name.clone(),
                &candidates,
                relay_control,
                Arc::clone(&self.runtime.admission),
            ) => {
                match dialed {
                    Some(raw) => DialAttempt::Connected(Box::new(raw)),
                    None => DialAttempt::Backoff,
                }
            }
            accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                match accepted {
                    Some((stream, noise)) => DialAttempt::Connected(Box::new(RawConnection {
                        stream,
                        noise,
                        local_attempt_id: None,
                        source: CandidateSource::StaticProfile,
                        carrier: CarrierKind::Tcp,
                    })),
                    None => DialAttempt::Retry,
                }
            }
            command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                match command {
                    Some(command) => self.handle_dial_control(command).await,
                    None => DialAttempt::Retry,
                }
            }
            () = self.runtime.shared.shutdown.cancelled() => DialAttempt::Shutdown,
        }
    }

    async fn handle_dial_control(&mut self, command: PeerControl) -> DialAttempt {
        match classify_dial_control(command) {
            DialControlAction::ConnectRelay(ticket) => {
                if !Self::dial_admitted(
                    &self.runtime.shared.store,
                    self.peer().public_key,
                    &self.runtime.admission,
                ) {
                    return DialAttempt::Backoff;
                }
                self.relay_grant_to_raw(*ticket, None, CandidateSource::LiveOffer)
                    .await
                    .map_or(DialAttempt::Backoff, |raw| {
                        DialAttempt::Connected(Box::new(raw))
                    })
            }
            DialControlAction::Retry(command) => {
                let mut active = None;
                let mut dormant = None;
                self.apply_control(command, &mut active, &mut dormant).await;
                DialAttempt::Retry
            }
        }
    }

    async fn dial_candidates_with(
        keypair: Arc<DeviceKeypair>,
        store: Arc<FedStore>,
        peer_key: PublicKey,
        peer_name: String,
        candidates: &[DirectCandidate],
        relay_control: Option<RelayControlHandle>,
        admission: Arc<PeerAdmission>,
    ) -> Option<RawConnection> {
        for candidate in candidates {
            // Re-read immediately before either relay-grant request or socket
            // creation; a wake from a parked select must not outrun a drain.
            if !Self::dial_admitted(&store, peer_key, &admission) {
                return None;
            }
            let attempt_id = mint_connection_attempt_id();
            if matches!(
                candidate.kind,
                DirectCandidateKind::Rendezvous(CandidateKind::Relay)
            ) {
                let Some(control) = relay_control.as_ref() else {
                    log::warn!(
                        "relay candidate for {peer_name} cannot dial without rendezvous control"
                    );
                    continue;
                };
                if !Self::dial_admitted(&store, peer_key, &admission) {
                    return None;
                }
                let grant =
                    tokio::time::timeout(RELAY_GRANT_BUDGET, control.request_grant(peer_key)).await;
                let ticket = match grant {
                    Ok(Ok(ticket)) => ticket,
                    Ok(Err(e)) => {
                        log::warn!("relay grant for {peer_name} failed: {e}");
                        return None;
                    }
                    Err(_) => {
                        log::warn!("relay grant for {peer_name} timed out");
                        return None;
                    }
                };
                if !Self::dial_admitted(&store, peer_key, &admission) {
                    return None;
                }
                let pipe_id = ticket.grant.pipe_id.clone();
                match Self::relay_ticket_to_raw(
                    &keypair,
                    peer_key,
                    ticket,
                    Some(attempt_id),
                    candidate.source,
                )
                .await
                {
                    Some(raw) => {
                        log::info!("connected to {peer_name} via relay websocket (pipe {pipe_id})");
                        return Some(raw);
                    }
                    None => return None,
                }
            }
            let Some(addr) = candidate.addr.as_deref() else {
                continue;
            };
            if !Self::dial_admitted(&store, peer_key, &admission) {
                return None;
            }
            let connect =
                tokio::time::timeout(DIRECT_CANDIDATE_BUDGET, TcpStream::connect(addr)).await;
            let Ok(Ok(mut stream)) = connect else {
                // Log the skip so the direct->relay fallover ordering is visible:
                // without this, a blocked or unreachable direct candidate is
                // dropped silently and the log jumps straight to the relay dial.
                log::debug!(
                    "direct dial to {} via {:?} candidate {} failed (connect timeout/refused); trying next candidate",
                    peer_name,
                    candidate.kind,
                    addr
                );
                continue;
            };
            let _ = stream.set_nodelay(true);
            let handshake = tokio::time::timeout(
                DIRECT_CANDIDATE_BUDGET,
                initiate(&mut stream, &keypair, peer_key),
            )
            .await;
            match handshake {
                Ok(Ok(noise)) => {
                    log::info!(
                        "connected to {} via {:?} candidate {}",
                        peer_name,
                        candidate.kind,
                        addr
                    );
                    return Some(RawConnection {
                        stream: Box::new(stream),
                        noise,
                        local_attempt_id: Some(attempt_id),
                        source: candidate.source,
                        carrier: CarrierKind::Tcp,
                    });
                }
                Ok(Err(e)) => {
                    log::warn!(
                        "Noise handshake to {} via {} failed: {e}; trying next candidate",
                        peer_name,
                        addr
                    );
                    continue;
                }
                Err(_) => {
                    log::debug!(
                        "Noise handshake to {} via {} timed out; trying next candidate",
                        peer_name,
                        addr
                    );
                    continue;
                }
            }
        }
        None
    }

    async fn relay_grant_to_raw(
        &self,
        ticket: RelayGrantTicket,
        local_attempt_id: Option<String>,
        source: CandidateSource,
    ) -> Option<RawConnection> {
        #[cfg(test)]
        if let Some(result) = self.take_test_relay_grant_attempt().await {
            return result;
        }
        Self::relay_ticket_to_raw(
            &self.runtime.shared.keypair,
            self.peer().public_key,
            ticket,
            local_attempt_id,
            source,
        )
        .await
    }

    async fn relay_ticket_to_raw(
        keypair: &DeviceKeypair,
        peer_key: PublicKey,
        ticket: RelayGrantTicket,
        local_attempt_id: Option<String>,
        source: CandidateSource,
    ) -> Option<RawConnection> {
        let role = RelayNoiseRole::for_side(ticket.grant.side);
        match connect_relay_noise(keypair, peer_key, &ticket, role).await {
            Ok((stream, noise)) => Some(RawConnection {
                stream: Box::new(stream),
                noise,
                local_attempt_id,
                source,
                carrier: CarrierKind::RelayWs,
            }),
            Err(error) => {
                log::warn!(
                    "relay websocket dial to {} for pipe {} failed: {error}",
                    ticket.grant.peer,
                    ticket.grant.pipe_id
                );
                None
            }
        }
    }

    async fn prepare_session(&self, mut raw: RawConnection) -> Option<PreparedSession> {
        let peer = self.peer();
        if !self.runtime.admission.new_session_allowed() {
            return None;
        }
        if Self::is_tombstoned(&self.runtime.shared.store, peer, &self.runtime.admission) {
            return None;
        }
        let ours = HelloParams {
            max_body_bytes: peer.max_body_bytes,
            max_in_flight: peer.max_in_flight,
            keepalive_interval_ms: peer.keepalive_interval_ms,
            incarnation: self.runtime.shared.store.incarnation().to_string(),
            ledger_epoch: self.runtime.shared.store.ledger_epoch().to_string(),
            device_name: hostname(),
            features: SUPPORTED_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
            connection_attempt_id: raw.local_attempt_id.clone(),
        };

        #[cfg(test)]
        self.wait_before_hello().await;
        let negotiated = match exchange_hello(&mut raw.stream, &mut raw.noise, &ours).await {
            Ok(n) => n,
            Err(e) => {
                log::warn!("hello with {} failed: {e}", peer.name);
                return None;
            }
        };

        if !self.runtime.admission.new_session_allowed() {
            return None;
        }
        if matches!(
            self.runtime
                .admission
                .roster_entry()
                .map(|entry| entry.provenance),
            Some(Provenance::OrgGrant(OrgMembership::Member))
        ) {
            if let Err(error) = self
                .runtime
                .shared
                .catalog
                .ensure_admission_facts_relay()
                .await
            {
                log::warn!(
                    "org-member session with {} lacks admission-facts relay capability: {error}",
                    peer.name
                );
                send_bye_frame(
                    &mut raw.stream,
                    &mut raw.noise,
                    INCOMPATIBLE_DAEMON_BYE,
                    "admission-facts relay capability is required",
                )
                .await;
                return None;
            }
        }
        let peer_fp = peer.public_key.fingerprint();
        match self
            .runtime
            .shared
            .store
            .send_log_has_unsettled_for_peer(&peer_fp)
        {
            Ok(true) if !negotiated.peer_supports_effects() => {
                log::warn!(
                    "peer {} omitted effects-v1 while unsettled mutating effects exist",
                    peer.name
                );
                send_bye_frame(
                    &mut raw.stream,
                    &mut raw.noise,
                    "fed_feature_downgrade",
                    "effects-v1 is required while mutating effects are unsettled",
                )
                .await;
                return None;
            }
            Ok(_) => {}
            Err(e) => {
                log::error!("send-log feature-stability check failed: {e}");
                return None;
            }
        }

        let local_is_initiator = raw.noise.is_initiator();
        let candidate = SessionCandidate {
            is_rekey_replacement: false,
            connection_attempt_id_hex: if local_is_initiator {
                raw.local_attempt_id.clone()
            } else {
                negotiated.peer_connection_attempt_id.clone()
            },
            initiator_pubkey: if local_is_initiator {
                self.runtime.shared.keypair.public()
            } else {
                peer.public_key
            },
        };

        Some(PreparedSession {
            stream: raw.stream,
            noise: raw.noise,
            negotiated,
            ours,
            candidate,
            source: raw.source,
            carrier: raw.carrier,
        })
    }

    /// Install the manager's authoritative active slot and update hub cadence in
    /// the same non-awaiting operation. Every activation path funnels through here.
    fn install_active_session(
        &self,
        active: &mut Option<ActivePeerSession>,
        session: ActivePeerSession,
    ) {
        assert!(
            active.is_none(),
            "active session slot must be empty before install"
        );
        *active = Some(session);
        self.runtime.shared.register_active_peer(self.peer());
    }

    /// Remove the manager's authoritative active slot and active-set entry
    /// together. Every close, dormancy, shutdown, and replacement path uses this.
    fn take_active_session(
        &self,
        active: &mut Option<ActivePeerSession>,
    ) -> Option<ActivePeerSession> {
        let session = active.take();
        if session.is_some() {
            self.runtime.shared.unregister_active_peer(self.peer());
        }
        session
    }

    async fn admit_prepared(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        mut prepared: PreparedSession,
    ) {
        // Redemption is a second authority boundary: a relay ticket can have
        // been minted before suspension, so preparation alone is insufficient.
        if !self.runtime.admission.new_session_allowed() {
            send_bye_frame(
                &mut prepared.stream,
                &mut prepared.noise,
                FED_SUSPENDED_BYE,
                "membership or assertion freshness refused session",
            )
            .await;
            return;
        }
        let Some(active_session) = active.as_ref() else {
            if let Some(session) = self.activate_prepared(prepared).await {
                self.install_active_session(active, session);
            }
            return;
        };

        let winner = choose_session_winner(&active_session.candidate, &prepared.candidate)
            .unwrap_or(SessionWinner::First);
        match winner {
            SessionWinner::First => {
                send_bye_frame(
                    &mut prepared.stream,
                    &mut prepared.noise,
                    DUPLICATE_SESSION_BYE,
                    "duplicate session lost deterministic arbitration",
                )
                .await;
            }
            SessionWinner::Second => {
                let active_session = self
                    .take_active_session(active)
                    .expect("replacement winner requires an active session");
                self.link
                    .admission
                    .close("active session lost duplicate arbitration");
                let _ = active_session.handle.bye(DUPLICATE_SESSION_BYE).await;
                let carrier = active_session.carrier;
                let reason = active_session
                    .task
                    .await
                    .unwrap_or_else(|e| CloseReason::Transport {
                        what: format!("session task failed: {e}"),
                    });
                self.after_session_close(&reason, carrier).await;
                if let Some(session) = self.activate_prepared(prepared).await {
                    self.install_active_session(active, session);
                }
            }
        }
    }

    async fn activate_prepared(&mut self, prepared: PreparedSession) -> Option<ActivePeerSession> {
        let peer_fp = self.peer().public_key.fingerprint();
        let durable_unsettled = match self
            .runtime
            .shared
            .store
            .send_log_has_unsettled_for_peer(&peer_fp)
        {
            Ok(has_rows) => has_rows,
            Err(error) => {
                log::error!("send-log activation scan failed for peer {peer_fp}: {error}");
                true
            }
        };
        let sentinel_present = self.recorded_sentinel_present_for_activation(
            &peer_fp,
            &prepared.negotiated.peer_ledger_epoch,
        );
        let recovery = activation_recovery_for_state(
            self.has_connected_before,
            durable_unsettled,
            sentinel_present,
            self.link.admission.obligations_clear(),
        );
        self.activate_prepared_with_recovery(prepared, recovery, None)
            .await
    }

    fn recorded_sentinel_present_for_activation(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
    ) -> bool {
        // Every session after the first is synchronously reconciled regardless of
        // sentinel state, so a durable existence read cannot change its mode.
        if self.has_connected_before {
            return false;
        }
        match self
            .runtime
            .shared
            .store
            .send_log_has_recorded_for_epoch(peer_fp, peer_ledger_epoch)
        {
            Ok(present) => present,
            Err(error) => {
                log::error!("send-log sentinel activation scan failed for peer {peer_fp}: {error}");
                true
            }
        }
    }

    async fn activate_prepared_with_recovery(
        &mut self,
        prepared: PreparedSession,
        recovery: ActivationRecovery,
        activation_deadline: Option<Instant>,
    ) -> Option<ActivePeerSession> {
        let peer = self.peer();
        let peer_fp = peer.public_key.fingerprint();
        let negotiated = prepared.negotiated.clone();
        let local_max_in_flight = prepared.ours.max_in_flight as usize;
        let carrier = prepared.carrier;
        let candidate = prepared.candidate.clone();
        let source = prepared.source;
        if !self.link.admission.transport_gate_ready() {
            log::warn!(
                "refusing org transport session for {} before session-driver creation",
                peer.name
            );
            return None;
        }
        let (driver, handle, events) = SessionDriver::new(
            prepared.stream,
            prepared.noise,
            negotiated.clone(),
            prepared.ours,
        );
        let driver_task = tokio::spawn(driver.run());
        let poisoned = self
            .runtime
            .shared
            .store
            .is_peer_epoch_poisoned(&peer_fp, &negotiated.peer_ledger_epoch);
        self.runtime.shared.health.set_poisoned_epoch(
            &peer.name,
            poisoned.then(|| negotiated.peer_ledger_epoch.clone()),
        );
        let Some((admission_generation, authority_generation, session_fence)) = self
            .link
            .admission
            .bind_session(handle.clone(), &negotiated, poisoned)
        else {
            driver_task.abort();
            return None;
        };
        let local_membership_generation = self.runtime.shared.local_membership.generation();
        match self
            .runtime
            .shared
            .store
            .send_log_settled_watermark(&peer_fp)
        {
            Ok(Some(watermark)) => {
                let _ = handle.set_watermark(watermark).await;
            }
            Ok(None) => {}
            Err(e) => log::error!("send-log session watermark load failed: {e}"),
        }

        let pending_status = Arc::clone(&self.link.pending_status);
        let (barrier_tx, startup_barrier) = if recovery.is_synchronous() {
            let (tx, rx) = oneshot::channel();
            (
                Some(tx),
                Some(StartupBarrier {
                    done: rx,
                    pending_status: Arc::clone(&pending_status),
                }),
            )
        } else {
            (None, None)
        };

        let driver_abort = driver_task.abort_handle();
        let session = PeerSession {
            shared: Arc::clone(&self.runtime.shared),
            peer: Arc::clone(&self.runtime.peer),
            negotiated: negotiated.clone(),
            handle: handle.clone(),
            link: Arc::clone(&self.link),
            startup_barrier,
            admission_generation,
            authority_generation,
            local_membership_generation,
            session_fence,
            tombstone_token: self.link.admission.tombstone_token(),
            membership_token: self.link.admission.membership_token(),
            effect_status_limiter: Arc::new(Mutex::new(EffectStatusLimiter::new())),
            startup_buffer_policy: StartupBufferPolicy::default(),
            #[cfg(test)]
            test_effect_status_lookup_panics: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            startup_buffered: None,
            #[cfg(test)]
            snapshot_send_failures: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            snapshot_send_attempts: Arc::new(AtomicU64::new(0)),
        };
        let task = tokio::spawn(async move {
            let reason = session.run(events).await;
            driver_task.abort();
            reason
        });

        let reconciliation = match recovery {
            ActivationRecovery::SynchronousDormant | ActivationRecovery::SynchronousReconnect => {
                let recovery =
                    self.synchronous_recovery_barrier(&peer_fp, &negotiated, handle.clone());
                match activation_deadline {
                    Some(deadline) => {
                        match tokio::time::timeout_at(deadline.into(), recovery).await {
                            Ok(result) => result,
                            Err(_) => {
                                task.abort();
                                let _ = task.await;
                                driver_abort.abort();
                                return None;
                            }
                        }
                    }
                    None => recovery.await,
                }
            }
            // Background is selected only for a fresh authority with no durable
            // unsettled rows, recorded sentinel, or generation obligations. This
            // final scan preserves that clean-start invariant; wire reconciliation
            // and owner delivery must remain synchronous and finish before admission opens.
            ActivationRecovery::Background => {
                self.recovery_barrier(&peer_fp, &negotiated, None).await
            }
        };
        if reconciliation != ReconcileResult::Complete {
            let poisoned = self
                .runtime
                .shared
                .store
                .is_peer_epoch_poisoned(&peer_fp, &negotiated.peer_ledger_epoch);
            self.runtime.shared.health.set_poisoned_epoch(
                &peer.name,
                poisoned.then(|| negotiated.peer_ledger_epoch.clone()),
            );
            let _ = handle.bye("fed_recovery_incomplete").await;
            self.link.admission.close("session recovery incomplete");
            task.abort();
            let _ = task.await;
            driver_abort.abort();
            return None;
        }
        if activation_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            task.abort();
            let _ = task.await;
            driver_abort.abort();
            return None;
        }
        if !self
            .link
            .activate_session(admission_generation, local_max_in_flight)
            .await
        {
            task.abort();
            let _ = task.await;
            driver_abort.abort();
            return None;
        }
        if let Some(tx) = barrier_tx {
            let _ = tx.send(());
        }
        self.runtime
            .shared
            .health
            .set_established(&peer.name, carrier);

        self.backoff = DIAL_BACKOFF_INITIAL;
        self.winning_transport = Some(source);
        self.has_connected_before = true;
        Some(ActivePeerSession {
            candidate,
            handle,
            task,
            carrier,
            negotiated,
        })
    }

    async fn synchronous_recovery_barrier(
        &self,
        peer_fp: &str,
        negotiated: &NegotiatedSession,
        handle: SessionHandle,
    ) -> ReconcileResult {
        #[cfg(test)]
        self.wait_before_recovery().await;
        self.recovery_barrier(peer_fp, negotiated, Some(handle))
            .await
    }

    async fn recovery_barrier(
        &self,
        peer_fp: &str,
        negotiated: &NegotiatedSession,
        handle: Option<SessionHandle>,
    ) -> ReconcileResult {
        let permit = RecoveryPermit::acquire(Arc::clone(&self.link.recovery_lock)).await;
        let result = if negotiated.peer_supports_effects() {
            match handle {
                Some(handle) => {
                    reconcile_peer(
                        Arc::clone(&self.runtime.shared.store),
                        peer_fp.to_string(),
                        negotiated.peer_ledger_epoch.clone(),
                        handle,
                        Arc::clone(&self.link.pending_status),
                        RecoveryContext {
                            owner: Some(self.link.recovery_owner()),
                            admission: Arc::clone(&self.link.admission),
                        },
                        &permit,
                    )
                    .await
                }
                None => ReconcileResult::Complete,
            }
        } else {
            ReconcileResult::Complete
        };
        if result != ReconcileResult::Complete {
            return result;
        }
        // The final scan is protected by the recovery lock, so activation cannot
        // observe Complete while a durable row or generation obligation remains.
        match self
            .runtime
            .shared
            .store
            .send_log_unsettled_for_peer(peer_fp)
        {
            Ok(rows) if rows.is_empty() && self.link.admission.obligations_clear() => {
                ReconcileResult::Complete
            }
            Ok(_) | Err(_) => ReconcileResult::Incomplete,
        }
    }

    async fn after_session_close(
        &self,
        reason: &CloseReason,
        carrier: CarrierKind,
    ) -> SessionCloseClass {
        let class = classify_close(reason, carrier);
        match class {
            SessionCloseClass::Partition | SessionCloseClass::Graceful => {
                self.link.teardown_reachable_close().await;
            }
            SessionCloseClass::Dormant => {}
        }
        class
    }

    async fn drain_control(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        while let Ok(command) = self.runtime.control_rx.try_recv() {
            self.apply_control(command, active, dormant).await;
        }
    }

    async fn apply_control(
        &mut self,
        command: PeerControl,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        match command {
            PeerControl::LiveCandidates(candidates) => {
                let received_at_ms = unix_now_ms();
                self.live_offers = candidates
                    .into_iter()
                    .map(|candidate| LiveOffer {
                        candidate,
                        received_at_ms,
                    })
                    .collect();
                self.backoff = DIAL_BACKOFF_INITIAL;
            }
            PeerControl::CandidatesRefreshed => {
                // Persisted candidates changed; reset backoff so the next loop
                // turn re-reads them and dials without waiting out the backoff.
                self.backoff = DIAL_BACKOFF_INITIAL;
            }
            PeerControl::SnapshotWithdrawn => {
                self.live_offers.clear();
                self.close_active_for_snapshot_withdrawal(active, dormant)
                    .await;
                if self.runtime.origin == PeerOrigin::RendezvousDiscovered {
                    self.withdrawn = true;
                }
            }
            PeerControl::RosterChanged(entry) => {
                if !entry.effective_verified() {
                    if self.link.admission.hard_fenced() {
                        self.close_active_for_tombstone(active, dormant).await;
                    } else {
                        self.close_active_for_roster(active, dormant).await;
                    }
                    // Providers are withdrawn only after the session drain has
                    // completed, so no provider task can cancel a ledgered effect.
                    self.link.invalidate_roster(entry).await;
                } else {
                    self.link.invalidate_roster(entry).await;
                }
            }
            PeerControl::LocalMembershipChanged { hard_fence } => {
                if hard_fence {
                    self.close_active_for_local_hard_fence(active, dormant)
                        .await;
                } else {
                    self.close_active_for_roster(active, dormant).await;
                }
                self.link.teardown_providers().await;
            }
            PeerControl::RelayGrant(ticket) => {
                if !self.runtime.admission.new_session_allowed() {
                    return;
                }
                if dormant
                    .as_ref()
                    .is_some_and(|state| Instant::now() >= state.deadline)
                {
                    let _ = dormant.take();
                    self.partition_dormant("dormant reconnect grace elapsed")
                        .await;
                    return;
                }
                if let Some(dormant_state) = dormant.take() {
                    let deadline_wait = dormant_state
                        .deadline
                        .saturating_duration_since(Instant::now());
                    let shutdown = self.runtime.shared.shutdown.clone();
                    // The control arm has already won run_dormant_turn's select,
                    // so carry the hard grace deadline into relay redemption.
                    tokio::select! {
                        raw = self.relay_grant_to_raw(
                            *ticket,
                            None,
                            CandidateSource::LiveOffer,
                        ) => {
                            match raw {
                                Some(raw) => {
                                    match self.prepare_and_promote_dormant(dormant_state, raw).await {
                                        DormantTransition::Promoted(session) => {
                                            self.install_active_session(active, session)
                                        }
                                        DormantTransition::Remain(state) => *dormant = Some(state),
                                        DormantTransition::Cleared | DormantTransition::Shutdown => {}
                                    }
                                }
                                None => *dormant = Some(dormant_state),
                            }
                        }
                        () = sleep(deadline_wait) => {
                            self.partition_dormant("dormant reconnect grace elapsed").await;
                        }
                        () = shutdown.cancelled() => {
                            self.link.teardown_reachable_close().await;
                        }
                    }
                    return;
                }

                if let Some(raw) = self
                    .relay_grant_to_raw(*ticket, None, CandidateSource::LiveOffer)
                    .await
                {
                    if let Some(prepared) = self.prepare_session(raw).await {
                        self.admit_prepared(active, prepared).await;
                    }
                }
            }
            PeerControl::Tombstone => {
                self.link.admission.publish_tombstone();
                self.close_active_for_tombstone(active, dormant).await;
                let name = self.peer().name.clone();
                self.runtime.shared.health.set(&name, "closed:tombstoned");
            }
            PeerControl::TombstoneCleared => {
                self.link.admission.clear_tombstone();
                self.backoff = DIAL_BACKOFF_INITIAL;
            }
        }
    }

    async fn close_active_for_snapshot_withdrawal(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        if dormant.take().is_some() {
            self.link.teardown_reachable_close().await;
        }
        if let Some(active) = self.take_active_session(active) {
            let carrier = active.carrier;
            let _ = active.handle.bye("fed_rdv_snapshot_absent").await;
            let reason = active
                .task
                .await
                .unwrap_or_else(|e| CloseReason::Transport {
                    what: format!("session task failed: {e}"),
                });
            self.after_session_close(&reason, carrier).await;
        }
    }

    async fn close_active_for_roster(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        if dormant.take().is_some() {
            self.link.teardown_reachable_close().await;
        }
        // Origin-side armed/handed-off MutationGuards are waited through the
        // authority obligation count. Serving-side admitted-unsettled dispatches
        // remain live and settle under ledger_dispatch_max; no provider
        // force-cancel is permitted on either ownership path.
        let drain_budget = Duration::from_millis(self.peer().ledger_dispatch_max_ms)
            + Duration::from_millis(fed_core::rdv::DRAIN_SETTLE_BUDGET_MS);
        let settled = self
            .link
            .admission
            .wait_for_drain(Instant::now() + drain_budget)
            .await;
        if !settled {
            log::warn!(
                "peer {} drain deadline expired; fencing without cancelling ledgered work",
                self.peer().name
            );
        }
        if let Some(active) = self.take_active_session(active) {
            let carrier = active.carrier;
            // Put the terminal bye on the wire before fencing the session task;
            // the fence is the authority safeguard, not the user-visible code.
            let _ = active.handle.bye(FED_SUSPENDED_BYE).await;
            self.link.admission.fence_session(FED_SUSPENDED_BYE);
            let reason = active
                .task
                .await
                .unwrap_or_else(|e| CloseReason::Transport {
                    what: format!("session task failed: {e}"),
                });
            self.after_session_close(&reason, carrier).await;
        } else {
            self.link.admission.fence_session(FED_SUSPENDED_BYE);
        }
    }

    async fn close_active_for_tombstone(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        self.link.admission.publish_tombstone();
        if dormant.take().is_some() {
            self.link.teardown_reachable_close().await;
        }
        if let Some(active) = self.take_active_session(active) {
            let carrier = active.carrier;
            let _ = active.handle.bye(TOMBSTONE_BYE).await;
            let reason = active
                .task
                .await
                .unwrap_or_else(|e| CloseReason::Transport {
                    what: format!("session task failed: {e}"),
                });
            self.after_session_close(&reason, carrier).await;
        }
    }

    async fn close_active_for_local_hard_fence(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        if dormant.take().is_some() {
            self.link.teardown_reachable_close().await;
        }
        self.link.admission.fence_session(TOMBSTONE_BYE);
        if let Some(active) = self.take_active_session(active) {
            let carrier = active.carrier;
            let _ = active.handle.bye(TOMBSTONE_BYE).await;
            let reason = active
                .task
                .await
                .unwrap_or_else(|e| CloseReason::Transport {
                    what: format!("session task failed: {e}"),
                });
            self.after_session_close(&reason, carrier).await;
        }
    }

    async fn close_active_for_shutdown(
        self,
        mut active: Option<ActivePeerSession>,
        dormant: Option<DormantPeerState>,
    ) {
        self.link.admission.close("peer runtime shutting down");
        if dormant.is_some() {
            self.link.teardown_reachable_close().await;
        }
        if let Some(active) = self.take_active_session(&mut active) {
            let carrier = active.carrier;
            let _ = active.handle.bye(SHUTDOWN_BYE).await;
            let reason = active
                .task
                .await
                .unwrap_or_else(|e| CloseReason::Transport {
                    what: format!("session task failed: {e}"),
                });
            self.after_session_close(&reason, carrier).await;
        }
    }

    async fn sleep_after_failed_dial(&mut self) -> Option<RawConnection> {
        let jitter = 1.0 + (rand_f64() - 0.5) * 0.4;
        let wait = self.backoff.mul_f64(jitter);
        self.backoff = (self.backoff * 2).min(DIAL_BACKOFF_CAP);
        tokio::select! {
            () = sleep(wait) => None,
            command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                match command {
                    Some(PeerControl::RelayGrant(ticket)) => {
                        self.relay_grant_to_raw(*ticket, None, CandidateSource::LiveOffer).await
                    }
                    Some(command) => {
                        // In this retry path, only a relay-grant message can
                        // create or keep the active session alive. Other control
                        // messages only update local manager state, so this
                        // connection should be considered closed only when both
                        // the active and dormant session slots are empty.
                        let mut active = None;
                        let mut dormant = None;
                        self.apply_control(command, &mut active, &mut dormant).await;
                        None
                    }
                    None => None,
                }
            }
            () = self.runtime.shared.shutdown.cancelled() => None,
        }
    }
}

const ORIGIN_COMPACTION_POLL_INTERVAL: Duration = Duration::from_secs(60);
const ORIGIN_COMPACTION_BATCH_ROWS: usize = 128;
const ORIGIN_COMPACTION_MAX_CONSECUTIVE_PASSES: usize = 2;

enum OriginCompactionEpochOutcome {
    Skipped,
    Compacted { rows: usize },
    Failed { error: String },
}

/// Run one round of fenced origin body compaction for every retained epoch.
///
/// SQLite discovery and each epoch unit run on the blocking pool. The epoch unit
/// owns its fence through the durable write and capacity-mirror release, so
/// cancelling this async task cannot split those two sides of the accounting.
async fn run_origin_compaction_pass(
    store: &Arc<FedStore>,
    peer_fp: &str,
    admission: &Arc<PeerAdmission>,
) -> bool {
    let discovery_store = Arc::clone(store);
    let discovery_peer_fp = peer_fp.to_string();
    let epochs = match tokio::task::spawn_blocking(move || {
        discovery_store
            .send_log_compaction_epochs(&discovery_peer_fp)
            .map_err(|error| error.to_string())
    })
    .await
    {
        Ok(Ok(epochs)) => epochs,
        Ok(Err(error)) => {
            log::error!("send-log compaction epoch scan failed for {peer_fp}: {error}");
            return false;
        }
        Err(error) => {
            log::error!("send-log compaction epoch scan task failed for {peer_fp}: {error}");
            return false;
        }
    };

    let mut made_progress = false;
    for epoch in epochs {
        let unit_store = Arc::clone(store);
        let unit_peer_fp = peer_fp.to_string();
        let unit_admission = Arc::clone(admission);
        let unit_epoch = epoch.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            unit_admission.observe_compaction_epoch(&unit_epoch);
            let Some(fence) = unit_admission.try_begin_compaction(&unit_epoch) else {
                return OriginCompactionEpochOutcome::Skipped;
            };
            let compacted = match unit_store.send_log_compact(
                &unit_peer_fp,
                &unit_epoch,
                ORIGIN_COMPACTION_BATCH_ROWS,
            ) {
                Ok(compacted) => compacted,
                Err(error) => {
                    drop(fence);
                    return OriginCompactionEpochOutcome::Failed {
                        error: error.to_string(),
                    };
                }
            };
            #[cfg(test)]
            unit_admission.wait_after_compaction_store();
            drop(fence);
            unit_admission.release_compacted_origin_bodies(compacted.released_body_bytes);
            OriginCompactionEpochOutcome::Compacted {
                rows: compacted.rows,
            }
        })
        .await;

        match outcome {
            Ok(OriginCompactionEpochOutcome::Skipped) => {}
            Ok(OriginCompactionEpochOutcome::Compacted { rows }) if rows != 0 => {
                made_progress = true;
                // Let newly unblocked admissions run before taking another epoch's batch.
                tokio::task::yield_now().await;
            }
            Ok(OriginCompactionEpochOutcome::Compacted { .. }) => {}
            Ok(OriginCompactionEpochOutcome::Failed { error }) => {
                log::error!("send-log compaction failed for {peer_fp} epoch {epoch}: {error}");
                return false;
            }
            Err(error) => {
                log::error!("send-log compaction task failed for {peer_fp} epoch {epoch}: {error}");
                return false;
            }
        }
    }
    admission.finish_origin_capacity_compaction_pass();
    made_progress
}

/// Per-peer origin retention worker. Quiescence wakes are intentionally
/// coalesced by Notify; bounded passes and executor yields keep it from
/// repeatedly reacquiring the fence ahead of mutations.
async fn run_origin_compaction_task(
    store: Arc<FedStore>,
    peer_fp: String,
    admission: Arc<PeerAdmission>,
    shutdown: CancellationToken,
    poll_interval: Duration,
) {
    loop {
        let quiescent = admission.compaction_quiescent.notified();
        let capacity = admission.compaction_capacity.notified();
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = sleep(poll_interval) => {},
            () = quiescent => {},
            () = capacity => {},
        }
        // Capacity wakeups use the same coalescing and bounded batches as
        // quiescence wakeups, so a drained peer cannot starve its own admission lane.
        for _ in 0..ORIGIN_COMPACTION_MAX_CONSECUTIVE_PASSES {
            if !run_origin_compaction_pass(&store, &peer_fp, &admission).await {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
}

impl PeerRuntime {
    /// Run this peer's connection lifecycle until shutdown.
    pub async fn run(self) {
        self.admission.ensure_exposure_retry_worker();
        let peer_fp = self.peer.public_key.fingerprint();
        let trigger_capacity = self
            .admission
            .reconstruct_origin_send_log_capacity(&self.shared.store, &peer_fp);
        let compaction_task = tokio::spawn(run_origin_compaction_task(
            Arc::clone(&self.shared.store),
            peer_fp,
            Arc::clone(&self.admission),
            self.shared.shutdown.clone(),
            ORIGIN_COMPACTION_POLL_INTERVAL,
        ));
        if trigger_capacity {
            self.admission.compaction_capacity.notify_one();
        }
        ConnectionManager::new(self).run().await;
        compaction_task.abort();
        let _ = compaction_task.await;
    }
}

fn mint_connection_attempt_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn classify_close(reason: &CloseReason, carrier: CarrierKind) -> SessionCloseClass {
    match reason {
        CloseReason::LocalBye { code } | CloseReason::PeerBye { code } if code == SHUTDOWN_BYE => {
            SessionCloseClass::Graceful
        }
        CloseReason::TransportClosed { code: Some(4000) } => match carrier {
            CarrierKind::RelayWs => SessionCloseClass::Dormant,
            CarrierKind::Tcp => {
                unreachable!("TCP sessions cannot carry WebSocket dormant close code 4000")
            }
        },
        _ => SessionCloseClass::Partition,
    }
}

fn activation_recovery_for_next_session(has_connected_before: bool) -> ActivationRecovery {
    if has_connected_before {
        ActivationRecovery::SynchronousReconnect
    } else {
        ActivationRecovery::Background
    }
}

fn activation_recovery_for_state(
    has_connected_before: bool,
    durable_unsettled: bool,
    sentinel_present: bool,
    obligations_clear: bool,
) -> ActivationRecovery {
    if durable_unsettled || sentinel_present || !obligations_clear {
        ActivationRecovery::SynchronousReconnect
    } else {
        activation_recovery_for_next_session(has_connected_before)
    }
}

fn dormant_reconnect_recovery_mode(
    previous_ledger_epoch: &str,
    negotiated: &NegotiatedSession,
) -> ActivationRecovery {
    if negotiated.peer_ledger_epoch == previous_ledger_epoch {
        ActivationRecovery::SynchronousDormant
    } else {
        // A new epoch must classify old rows ambiguous before fresh traffic starts.
        ActivationRecovery::SynchronousReconnect
    }
}

async fn send_bye_frame(
    stream: &mut BoxedSessionStream,
    noise: &mut NoiseSession,
    code: &str,
    message: &str,
) {
    let header = serde_json::to_vec(&serde_json::json!({
        "type": "bye",
        "code": code,
        "message": message,
    }))
    .expect("bye serialization cannot fail");
    let frame = encode_frame(&header, &[]);
    let _ = noise.send_all(stream, &frame).await;
}

pub struct StartupBufferBudget {
    retained_body_bytes: AtomicU64,
    byte_limit: u64,
}

impl StartupBufferBudget {
    fn new(byte_limit: u64) -> Self {
        Self {
            retained_body_bytes: AtomicU64::new(0),
            byte_limit,
        }
    }

    fn try_reserve(&self, body_bytes: u64) -> bool {
        self.retained_body_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(body_bytes)
                    .filter(|total| *total <= self.byte_limit)
            })
            .is_ok()
    }

    fn release(&self, body_bytes: u64) {
        if body_bytes == 0 {
            return;
        }
        self.retained_body_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_sub(body_bytes)
            })
            .expect("startup buffer aggregate accounting underflow");
    }

    #[cfg(test)]
    fn retained_body_bytes(&self) -> u64 {
        self.retained_body_bytes.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy)]
struct StartupBufferPolicy {
    event_limit: usize,
    session_byte_limit: u64,
}

impl Default for StartupBufferPolicy {
    fn default() -> Self {
        Self {
            event_limit: STARTUP_BUFFER_EVENT_LIMIT,
            session_byte_limit: STARTUP_BUFFER_SESSION_BYTE_LIMIT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupBufferOverflow {
    EventCount,
    SessionBytes,
    ProcessBytes,
}

struct StartupEventQueue {
    events: VecDeque<SessionEvent>,
    retained_body_bytes: u64,
    policy: StartupBufferPolicy,
    aggregate: Arc<StartupBufferBudget>,
}

impl StartupEventQueue {
    fn with_policy(policy: StartupBufferPolicy, aggregate: Arc<StartupBufferBudget>) -> Self {
        Self {
            events: VecDeque::new(),
            retained_body_bytes: 0,
            policy,
            aggregate,
        }
    }

    fn event_body_bytes(event: &SessionEvent) -> u64 {
        match event {
            SessionEvent::Frame(frame) => u64::try_from(frame.body.len()).unwrap_or(u64::MAX),
            SessionEvent::Watermark(_) | SessionEvent::Closed(_) => 0,
        }
    }

    fn try_push(&mut self, event: SessionEvent) -> Result<(), StartupBufferOverflow> {
        if self.events.len() >= self.policy.event_limit {
            return Err(StartupBufferOverflow::EventCount);
        }
        let body_bytes = Self::event_body_bytes(&event);
        let retained_body_bytes = self
            .retained_body_bytes
            .checked_add(body_bytes)
            .filter(|total| *total <= self.policy.session_byte_limit)
            .ok_or(StartupBufferOverflow::SessionBytes)?;
        if !self.aggregate.try_reserve(body_bytes) {
            return Err(StartupBufferOverflow::ProcessBytes);
        }
        self.events.push_back(event);
        self.retained_body_bytes = retained_body_bytes;
        Ok(())
    }

    fn pop_front(&mut self) -> Option<SessionEvent> {
        let event = self.events.pop_front()?;
        let body_bytes = Self::event_body_bytes(&event);
        self.retained_body_bytes = self.retained_body_bytes.saturating_sub(body_bytes);
        self.aggregate.release(body_bytes);
        Some(event)
    }

    fn clear(&mut self) {
        self.events.clear();
        let retained_body_bytes = std::mem::take(&mut self.retained_body_bytes);
        self.aggregate.release(retained_body_bytes);
    }
}

impl Drop for StartupEventQueue {
    fn drop(&mut self) {
        self.clear();
    }
}

/// One established, negotiated session's composition state.
struct StartupBarrier {
    done: oneshot::Receiver<()>,
    pending_status: PendingStatusQueries,
}

struct PeerSession {
    shared: Arc<Shared>,
    peer: Arc<Peer>,
    negotiated: NegotiatedSession,
    handle: SessionHandle,
    link: Arc<PeerLink>,
    startup_barrier: Option<StartupBarrier>,
    admission_generation: u64,
    authority_generation: u64,
    local_membership_generation: u64,
    session_fence: CancellationToken,
    tombstone_token: CancellationToken,
    membership_token: CancellationToken,
    effect_status_limiter: Arc<Mutex<EffectStatusLimiter>>,
    startup_buffer_policy: StartupBufferPolicy,
    #[cfg(test)]
    test_effect_status_lookup_panics: Arc<AtomicBool>,
    #[cfg(test)]
    startup_buffered: Option<Arc<Notify>>,
    #[cfg(test)]
    snapshot_send_failures: Arc<AtomicU64>,
    #[cfg(test)]
    snapshot_send_attempts: Arc<AtomicU64>,
}

struct EffectStatusLimiter {
    outstanding: usize,
    tokens: f64,
    last_refill: Instant,
    rate_limited_once: bool,
}

enum EffectStatusAdmission {
    Admit,
    Busy,
    Drop,
}

impl EffectStatusLimiter {
    fn new() -> Self {
        Self {
            outstanding: 0,
            tokens: EFFECT_STATUS_RATE_BURST,
            last_refill: Instant::now(),
            rate_limited_once: false,
        }
    }

    fn admit(&mut self) -> EffectStatusAdmission {
        self.refill();
        if self.outstanding >= EFFECT_STATUS_CONCURRENT_LIMIT {
            return EffectStatusAdmission::Busy;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            self.outstanding += 1;
            self.rate_limited_once = false;
            return EffectStatusAdmission::Admit;
        }
        if self.rate_limited_once {
            EffectStatusAdmission::Drop
        } else {
            self.rate_limited_once = true;
            EffectStatusAdmission::Busy
        }
    }

    fn finish(&mut self) {
        self.outstanding = self.outstanding.saturating_sub(1);
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens =
            (self.tokens + elapsed * EFFECT_STATUS_RATE_PER_SECOND).min(EFFECT_STATUS_RATE_BURST);
        if self.tokens >= 1.0 {
            self.rate_limited_once = false;
        }
    }
}

/// State for one in-flight OUTBOUND effect (a local consumer's call we
/// forwarded to the peer).
struct OutboundEffect {
    peer_fp: String,
    reply: oneshot::Sender<OutboundReply>,
    mutating: bool,
}

struct OutboundTerminal {
    kind: CallFrameKind,
    body: Vec<u8>,
    body_omitted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LedgeredTerminalDisposition {
    Recorded,
    NotSent,
    Ambiguous,
}

enum OutboundReply {
    Terminal(OutboundTerminal),
    Recovery(RecoverySettlement),
    LocalError(subc_protocol::ErrorBody),
}

#[derive(Clone)]
pub(crate) struct RecoveryOwner {
    peer_fp: String,
    admission: Arc<PeerAdmission>,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
}

impl RecoveryOwner {
    pub(crate) fn matches_peer(&self, peer_fp: &str) -> bool {
        self.peer_fp == peer_fp
    }

    pub(crate) fn effects(&self) -> Vec<EffectRef> {
        self.admission.recovery_effects()
    }

    pub(crate) fn resolve_vacuous(&self, effect: &EffectRef) {
        if self.admission.owns_recovery(effect) {
            self.admission.resolve_recovery(effect);
        }
    }

    pub(crate) fn poison_epoch(&self, epoch: &str) {
        self.admission.poison_epoch(epoch);
    }

    pub(crate) async fn deliver(&self, effect: &EffectRef, settlement: RecoverySettlement) {
        if !self.admission.owns_recovery(effect) {
            return;
        }
        let waiter = {
            let mut outbound = self.outbound.lock().await;
            match outbound.remove(effect) {
                Some(waiter) if waiter.peer_fp == self.peer_fp => Some(waiter),
                Some(waiter) => {
                    outbound.insert(effect.clone(), waiter);
                    return;
                }
                None => None,
            }
        };
        // Recovery owns and disarms the obligation before making completion observable.
        self.admission.resolve_recovery(effect);
        if let Some(waiter) = waiter {
            let _ = waiter.reply.send(OutboundReply::Recovery(settlement));
        }
    }
}

impl PeerSession {
    fn peer(&self) -> &Peer {
        &self.peer
    }

    fn serving_admission(&self, reachability: Arc<LedgerReachability>) -> Arc<dyn EffectAdmission> {
        let peer = self.peer();
        if self.negotiated.peer_supports_effects() {
            self.shared.health.set_ledger_capacity(
                &peer.name,
                peer.max_ledger_bytes_per_peer,
                self.negotiated.peer_max_body_bytes,
                peer.max_in_flight,
            );
            Arc::new(
                LedgerAdmission::with_reachability(
                    Arc::clone(&self.shared.store),
                    peer.max_ledger_rows_per_peer,
                    peer.max_ledger_bytes_per_peer,
                    reachability,
                    Arc::clone(&self.link.pure_dedup),
                )
                .with_quota_observer(self.shared.health.ledger_quota_observer(&peer.name)),
            )
        } else {
            Arc::new(RingAdmission::with_tracker(Arc::clone(
                &self.link.pure_dedup,
            )))
        }
    }

    async fn run(mut self, mut events: mpsc::Receiver<SessionEvent>) -> CloseReason {
        let startup_barrier = self.startup_barrier.take();
        let mut catalog_rx = self.shared.catalog_tx.subscribe();
        let peer = self.peer();
        let fingerprint = peer.public_key.fingerprint();
        let close_reason: CloseReason;

        // Serving side: the forwarder for this peer's inbound calls.
        let (fwd_out_tx, mut fwd_out_rx) = mpsc::channel::<OutboundCallFrame>(64);
        let dispatch = Arc::new(PeerDispatch::new(
            Arc::clone(&self.shared.dispatch),
            subc_protocol::BindIdentity {
                project_root: peer.bind_identity.project_root.clone(),
                harness: peer.bind_identity.harness.clone(),
                session: peer.bind_identity.session.clone(),
            },
        ));
        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&self.shared.store),
            fingerprint.clone(),
        ));
        let retention = Arc::new(LedgerRetention::with_reachability(
            Arc::clone(&self.shared.store),
            fingerprint.clone(),
            peer.ledger_retention_grace_ms,
            Arc::clone(&reachability),
        ));
        let admission = self.serving_admission(Arc::clone(&reachability));
        let forwarder = Arc::new(Forwarder::with_execution_budget_and_authority(
            dispatch,
            admission,
            Arc::clone(&self.shared.store),
            fingerprint.clone(),
            Arc::clone(&self.link.execution_budget),
            Duration::from_millis(peer.ledger_dispatch_max_ms),
            self.negotiated.peer_supports_effects(),
            self.negotiated.peer_max_body_bytes,
            Some(Arc::clone(&self.link.admission)),
            fwd_out_tx,
        ));

        let mut buffered_events = StartupEventQueue::with_policy(
            self.startup_buffer_policy,
            Arc::clone(&self.shared.startup_buffer_budget),
        );
        if let Some(barrier) = startup_barrier {
            if let Some(reason) = self
                .wait_for_startup_barrier(&mut events, &mut buffered_events, barrier, &catalog_rx)
                .await
            {
                forwarder.shutdown();
                return reason;
            }
        }

        // A newly established peer reads the retained value explicitly because
        // watch::Receiver::changed does not report values published before subscribe.
        let mut last_sent_catalog: Option<(u64, u64)> = None;
        let initial_catalog = catalog_rx.borrow_and_update().clone();
        if let Some(reason) = self
            .handle_catalog_value(initial_catalog, &mut last_sent_catalog)
            .await
        {
            retention.close_reachable_time();
            forwarder.shutdown();
            return reason;
        }

        let mut catalog_open = true;
        let mut prune_tick =
            tokio::time::interval(Duration::from_millis(peer.keepalive_interval_ms));
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            if let Some(event) = buffered_events.pop_front() {
                if let Some(reason) = self
                    .handle_session_event(Some(event), &forwarder, &retention)
                    .await
                {
                    close_reason = reason;
                    break;
                }
                continue;
            }
            tokio::select! {
                event = events.recv() => {
                    if let Some(reason) = self
                        .handle_session_event(event, &forwarder, &retention)
                        .await
                    {
                        close_reason = reason;
                        break;
                    }
                }
                // Serving side → wire: forwarder terminals.
                Some(out) = fwd_out_rx.recv() => {
                    let OutboundCallFrame {
                        effect,
                        kind,
                        body,
                        body_omitted,
                    } = out;
                    if body.len() as u64 > self.negotiated.peer_max_body_bytes {
                        log::error!(
                            "forwarder emitted {} bytes above peer body cap {} for {}:{}",
                            body.len(),
                            self.negotiated.peer_max_body_bytes,
                            effect.incarnation,
                            effect.seq,
                        );
                    }
                    let header = call_frame_header(
                        &effect.incarnation,
                        effect.seq,
                        kind,
                        false,
                        true,
                        body_omitted,
                    );
                    let _ = self.handle.send(OutboundFrame { header_json: header, body }).await;
                }
                changed = catalog_rx.changed(), if catalog_open => {
                    let catalog = match changed {
                        Ok(()) => catalog_rx.borrow_and_update().clone(),
                        Err(_) => {
                            // Sender closure is benign. Consume the final retained
                            // value once, then leave catalog updates disabled while
                            // the session continues until its own shutdown signal.
                            catalog_open = false;
                            catalog_rx.borrow().clone()
                        }
                    };
                    if let Some(reason) = self
                        .handle_catalog_value(catalog, &mut last_sent_catalog)
                        .await
                    {
                        close_reason = reason;
                        break;
                    }
                }
                () = self.link.admission.changed.notified() => {
                    let catalog = { catalog_rx.borrow().clone() };
                    if let Some(Ok(catalog)) = catalog {
                        self.send_snapshot(&catalog, &mut last_sent_catalog).await;
                    }
                }
                _ = prune_tick.tick() => {
                    let catalog = { catalog_rx.borrow().clone() };
                    if let Some(Ok(catalog)) = catalog {
                        self.send_snapshot(&catalog, &mut last_sent_catalog).await;
                    }
                    retention.prune_due();
                }
                () = self.session_fence.cancelled() => {
                    close_reason = CloseReason::LocalBye {
                        code: "fed_admission_fenced".to_string(),
                    };
                    break;
                }
                () = self.tombstone_token.cancelled() => {
                    close_reason = CloseReason::LocalBye {
                        code: TOMBSTONE_BYE.to_string(),
                    };
                    break;
                }
                () = self.membership_token.cancelled() => {
                    close_reason = CloseReason::LocalBye {
                        code: ROSTER_SUSPENDED_BYE.to_string()
                    };
                    break;
                }
                () = self.shared.shutdown.cancelled() => {
                    close_reason = self.shutdown_close_reason(&catalog_rx).await;
                    break;
                }
            }
        }

        // A membership drain keeps admitted serving dispatches alive instead of
        // cancelling them. Other close causes retain the existing shutdown path.
        let membership_drain =
            self.link.admission.membership_refused() && !self.link.admission.hard_fenced();
        if membership_drain {
            forwarder
                .drain_until(
                    Instant::now()
                        + Duration::from_millis(peer.ledger_dispatch_max_ms)
                        + Duration::from_millis(fed_core::rdv::DRAIN_SETTLE_BUDGET_MS),
                )
                .await;
        } else {
            forwarder.shutdown();
        }
        // Reachability and provider teardown remain per-session; peer-link origin
        // state is torn down by ConnectionManager after it classifies the close.
        retention.close_reachable_time();
        close_reason
    }

    async fn wait_for_startup_barrier(
        &self,
        events: &mut mpsc::Receiver<SessionEvent>,
        buffered_events: &mut StartupEventQueue,
        mut barrier: StartupBarrier,
        catalog_rx: &watch::Receiver<CatalogWatchValue>,
    ) -> Option<CloseReason> {
        loop {
            tokio::select! {
                _ = &mut barrier.done => return None,
                event = events.recv() => match event {
                    Some(SessionEvent::Frame(frame)) => {
                        if let Some(frame) = self.route_startup_frame(frame, &barrier.pending_status).await {
                            if let Err(overflow) = buffered_events.try_push(SessionEvent::Frame(frame)) {
                                return Some(self.startup_buffer_overflow(
                                    buffered_events,
                                    &barrier.pending_status,
                                    overflow,
                                ).await);
                            }
                            #[cfg(test)]
                            if let Some(buffered) = self.startup_buffered.as_ref() {
                                buffered.notify_waiters();
                            }
                        }
                    }
                    Some(SessionEvent::Watermark(watermark)) => {
                        if let Err(overflow) = buffered_events.try_push(SessionEvent::Watermark(watermark)) {
                            return Some(self.startup_buffer_overflow(
                                buffered_events,
                                &barrier.pending_status,
                                overflow,
                            ).await);
                        }
                    }
                    Some(SessionEvent::Closed(reason)) => {
                        barrier.pending_status.lock().await.clear();
                        log::info!("session with {} closed before startup barrier completed: {reason:?}", self.peer().name);
                        self.shared
                            .health
                            .set(&self.peer().name, format!("closed:{reason:?}"));
                        return Some(reason);
                    }
                    None => {
                        barrier.pending_status.lock().await.clear();
                        return Some(CloseReason::LocalBye {
                            code: SHUTDOWN_BYE.to_string(),
                        });
                    }
                },
                () = self.shared.shutdown.cancelled() => {
                    return Some(self.shutdown_close_reason(catalog_rx).await);
                }
            }
        }
    }

    async fn startup_buffer_overflow(
        &self,
        buffered_events: &mut StartupEventQueue,
        pending_status: &PendingStatusQueries,
        overflow: StartupBufferOverflow,
    ) -> CloseReason {
        buffered_events.clear();
        pending_status.lock().await.clear();
        log::warn!(
            "startup recovery buffer overflow for {} ({overflow:?}); closing fail-closed",
            self.peer().name
        );
        let _ = self.handle.bye(STARTUP_BUFFER_OVERFLOW_BYE).await;
        // A recovery query can begin after the first clear. Fence transport writes,
        // then clear again: pre-fence waiters are woken by the clear, while any
        // post-fence query removes itself immediately when its send is refused.
        self.handle.fence();
        pending_status.lock().await.clear();
        CloseReason::LocalBye {
            code: STARTUP_BUFFER_OVERFLOW_BYE.to_string(),
        }
    }

    async fn route_startup_frame(
        &self,
        frame: FedFrame,
        pending_status: &PendingStatusQueries,
    ) -> Option<FedFrame> {
        match frame {
            FedFrame {
                header:
                    FedHeader::EffectStatusResult {
                        effect,
                        status,
                        k,
                        body_omitted,
                        ledger_complete,
                        ledger_epoch,
                    },
                body,
            } => {
                if let Some(answer) = StatusQueryAnswer::from_wire(
                    status,
                    k,
                    body_omitted,
                    ledger_complete,
                    ledger_epoch,
                    body,
                ) {
                    if let Some(reply) = pending_status.lock().await.remove(&effect) {
                        let _ = reply.send(answer);
                    }
                }
                None
            }
            frame => Some(frame),
        }
    }

    async fn clear_pending_on_session_end(
        event: &Option<SessionEvent>,
        pending_status: &PendingStatusQueries,
    ) {
        if matches!(event, Some(SessionEvent::Closed(_)) | None) {
            pending_status.lock().await.clear();
        }
    }

    async fn handle_session_event(
        &self,
        event: Option<SessionEvent>,
        forwarder: &Arc<Forwarder<PeerDispatch>>,
        retention: &Arc<LedgerRetention>,
    ) -> Option<CloseReason> {
        Self::clear_pending_on_session_end(&event, &self.link.pending_status).await;
        match event {
            Some(SessionEvent::Frame(frame)) => {
                self.on_frame(frame, forwarder, retention).await;
                None
            }
            Some(SessionEvent::Watermark(watermark)) => {
                let admitted = self
                    .link
                    .admission
                    .inbound_permit_with_local_generation(
                        self.admission_generation,
                        self.authority_generation,
                        self.local_membership_generation,
                    )
                    .and_then(|permit| permit.admit_dispatch());
                let Some(_admission_guard) = admitted else {
                    return Some(CloseReason::LocalBye {
                        code: "fed_admission_fenced".to_string(),
                    });
                };
                retention.note_watermark(&watermark);
                None
            }
            Some(SessionEvent::Closed(reason)) => {
                log::info!("session with {} closed: {reason:?}", self.peer().name);
                self.shared
                    .health
                    .set(&self.peer().name, format!("closed:{reason:?}"));
                Some(reason)
            }
            None => Some(CloseReason::LocalBye {
                code: SHUTDOWN_BYE.to_string(),
            }),
        }
    }

    async fn handle_catalog_value(
        &self,
        catalog: CatalogWatchValue,
        last_sent_catalog: &mut Option<(u64, u64)>,
    ) -> Option<CloseReason> {
        match catalog {
            Some(Ok(local)) => {
                self.send_snapshot(&local, last_sent_catalog).await;
                None
            }
            Some(Err(terminal)) => {
                log::error!(
                    "catalog daemon wire-version incompatibility; refusing to retry: {}",
                    terminal.message
                );
                let _ = self.handle.bye(INCOMPATIBLE_DAEMON_BYE).await;
                Some(CloseReason::LocalBye {
                    code: INCOMPATIBLE_DAEMON_BYE.to_string(),
                })
            }
            None => None,
        }
    }

    async fn shutdown_close_reason(
        &self,
        catalog_rx: &watch::Receiver<CatalogWatchValue>,
    ) -> CloseReason {
        let incompatible = matches!(&*catalog_rx.borrow(), Some(Err(_)));
        let code = if incompatible {
            INCOMPATIBLE_DAEMON_BYE
        } else {
            SHUTDOWN_BYE
        };
        let _ = self.handle.bye(code).await;
        CloseReason::LocalBye {
            code: code.to_string(),
        }
    }

    /// Build and send the peer-filtered snapshot for a new daemon generation.
    /// The wire generation remains independently minted per peer. Failed sends
    /// deliberately leave the daemon generation stale so the prune tick retries.
    async fn send_snapshot(
        &self,
        local: &LocalCatalog,
        last_sent_catalog: &mut Option<(u64, u64)>,
    ) {
        let authority = self.link.admission.authority_snapshot();
        let catalog_key = (local.generation, authority.authority_generation);
        if *last_sent_catalog == Some(catalog_key) {
            return;
        }
        let body_value = build_snapshot_with_exposure(
            &local.modules,
            self.peer(),
            authority.effective_verified && !authority.exposure_indeterminate,
            authority.org_grant_exposure.as_deref(),
            self.negotiated.peer_supports_mgmt(),
        );
        let body = serde_json::to_vec(&body_value).expect("snapshot serialization cannot fail");
        let generation = match self.shared.store.next_catalog_generation() {
            Ok(g) => g,
            Err(e) => {
                log::error!("catalog generation mint failed: {e}");
                return;
            }
        };
        if body.len() as u64 > self.negotiated.peer_max_body_bytes {
            log::error!(
                "exposed snapshot ({} bytes) exceeds peer cap; not sending",
                body.len()
            );
            return;
        }
        if self
            .send_catalog_frame(OutboundFrame {
                header_json: catalog_header(generation),
                body,
            })
            .await
        {
            *last_sent_catalog = Some(catalog_key);
        }
    }

    async fn send_catalog_frame(&self, frame: OutboundFrame) -> bool {
        #[cfg(test)]
        {
            self.snapshot_send_attempts.fetch_add(1, Ordering::Relaxed);
            if self
                .snapshot_send_failures
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
            {
                return false;
            }
        }
        self.handle.send(frame).await.is_ok()
    }

    async fn refuse_inbound_call(&self, effect: &EffectRef, code: &str, message: &str) {
        let body = serde_json::to_vec(&subc_protocol::ErrorBody {
            code: code.to_string(),
            message: message.to_string(),
        })
        .expect("federation refusal body is serializable");
        let header =
            call_frame_header(&effect.incarnation, effect.seq, "error", false, true, false);
        let _ = self
            .handle
            .send(OutboundFrame {
                header_json: header,
                body,
            })
            .await;
    }

    async fn on_frame(
        &self,
        frame: FedFrame,
        forwarder: &Arc<Forwarder<PeerDispatch>>,
        retention: &Arc<LedgerRetention>,
    ) {
        match frame.header {
            FedHeader::Call {
                effect,
                module,
                surface,
                mutating,
                confirmed_watermark,
                deadline_ms,
            } => {
                if self.negotiated.peer_supports_effects() && mutating.is_none() {
                    log::warn!(
                        "peer {} omitted mutating on an effects-v1 call",
                        self.peer().name
                    );
                    let _ = self.handle.bye("fed_protocol_violation").await;
                    return;
                }
                let Some(permit) = self.link.admission.inbound_permit_with_local_generation(
                    self.admission_generation,
                    self.authority_generation,
                    self.local_membership_generation,
                ) else {
                    if self.link.admission.membership_refused() {
                        self.refuse_inbound_call(
                            &effect,
                            FED_SUSPENDED_BYE,
                            "peer membership is suspended",
                        )
                        .await;
                    } else {
                        let _ = self.handle.bye("fed_admission_fenced").await;
                    }
                    return;
                };
                // Linearize publication versus watermark use and dispatch under the authority.
                let Some(_dispatch_guard) = permit.admit_dispatch() else {
                    if self.link.admission.membership_refused() {
                        self.refuse_inbound_call(
                            &effect,
                            FED_SUSPENDED_BYE,
                            "peer membership is suspended",
                        )
                        .await;
                    } else {
                        let _ = self.handle.bye("fed_admission_fenced").await;
                    }
                    return;
                };
                let ledgered =
                    self.negotiated.peer_supports_effects() && matches!(mutating, Some(true));
                let fallback_watermark = confirmed_watermark.clone();
                if !ledgered {
                    if let Some(watermark) = confirmed_watermark.as_ref() {
                        retention.note_watermark(watermark);
                    }
                }
                let authority_snapshot = permit.snapshot.clone();
                forwarder
                    .on_call(
                        self.peer(),
                        InboundCall {
                            effect,
                            module,
                            surface,
                            mutating,
                            confirmed_watermark,
                            peer_mgmt_v1: self.negotiated.peer_supports_mgmt(),
                            authority_snapshot,
                            deadline_ms,
                            body: frame.body,
                        },
                    )
                    .await;
                if ledgered {
                    // Admission normally folds the watermark into its durable row. A
                    // refusal or replay writes no admitted row, so the read-first fallback
                    // preserves that watermark without adding a common-path fsync.
                    if let Some(watermark) = fallback_watermark.as_ref() {
                        retention.note_watermark_if_unconfirmed(watermark);
                    }
                }
            }
            FedHeader::CallCancel { effect } => {
                forwarder.on_cancel(&effect).await;
            }
            FedHeader::CallFrame {
                effect,
                kind,
                body_omitted,
                ..
            } => {
                // Phase 1: unary only — push/stream frames before the
                // terminal are relayed as-is? No consumer path exists for
                // them (the local unary caller sees only the terminal), so
                // non-terminal frames are dropped here; §8.5 keeps them
                // legal on the wire for phase-2 streaming.
                if !kind.is_terminal() {
                    return;
                }
                let mut pending = self.link.outbound.lock().await;
                let Some(entry) = pending.remove(&effect) else {
                    return; // late frame after settle: dropped (§8.4/§8.5)
                };
                drop(pending);
                let _ = entry.reply.send(OutboundReply::Terminal(OutboundTerminal {
                    kind,
                    body: frame.body,
                    body_omitted,
                }));
            }
            FedHeader::Catalog { generation } => {
                if let Err(error) = self.link.process_catalog(generation, &frame.body).await {
                    log::warn!("peer snapshot rejected: {error}");
                    let _ = self.handle.bye("fed_protocol_violation").await;
                }
            }
            FedHeader::EffectStatus { effect } => {
                self.on_effect_status(effect).await;
            }
            FedHeader::EffectStatusResult {
                effect,
                status,
                k,
                body_omitted,
                ledger_complete,
                ledger_epoch,
            } => {
                if let Some(answer) = StatusQueryAnswer::from_wire(
                    status,
                    k,
                    body_omitted,
                    ledger_complete,
                    ledger_epoch,
                    frame.body,
                ) {
                    if let Some(reply) = self.link.pending_status.lock().await.remove(&effect) {
                        let _ = reply.send(answer);
                    }
                }
            }
            FedHeader::Hello(_) | FedHeader::Keepalive { .. } | FedHeader::Bye { .. } => {
                unreachable!("session driver consumes control frames")
            }
            FedHeader::Unknown { .. } => {}
        }
    }

    async fn on_effect_status(&self, effect: EffectRef) {
        match self.effect_status_limiter.lock().await.admit() {
            EffectStatusAdmission::Admit => {
                let store = Arc::clone(&self.shared.store);
                let peer_fp = self.peer().public_key.fingerprint();
                let peer_max_body = self.negotiated.peer_max_body_bytes;
                let handle = self.handle.clone();
                let limiter = Arc::clone(&self.effect_status_limiter);
                let fallback_effect = effect.clone();
                let fallback_peer_fp = peer_fp.clone();
                let fallback_ledger_epoch = store.ledger_epoch().to_string();
                #[cfg(test)]
                let lookup_panics = Arc::clone(&self.test_effect_status_lookup_panics);
                tokio::spawn(async move {
                    let answer = tokio::task::spawn_blocking(move || {
                        #[cfg(test)]
                        if lookup_panics.load(Ordering::SeqCst) {
                            panic!("forced effect-status lookup failure");
                        }
                        effect_status_answer(&store, &peer_fp, &effect, peer_max_body)
                    })
                    .await;
                    let (header, body) = match answer {
                        Ok(answer) => answer,
                        Err(error) => {
                            log::error!(
                                "effect-status lookup task failed for {}:{} from {}: {error}",
                                fallback_effect.incarnation,
                                fallback_effect.seq,
                                fallback_peer_fp
                            );
                            busy_effect_status(&fallback_effect, &fallback_ledger_epoch)
                        }
                    };
                    let _ = handle
                        .send(OutboundFrame {
                            header_json: header,
                            body,
                        })
                        .await;
                    limiter.lock().await.finish();
                });
            }
            EffectStatusAdmission::Busy => {
                // `ledger_complete` is schema-required but meaningless for busy;
                // true avoids implying an incomplete ledger for a throttled query.
                let header = effect_status_result_header(
                    &effect.incarnation,
                    effect.seq,
                    self.shared.store.ledger_epoch(),
                    EffectStatusKind::Busy,
                    None,
                    false,
                    true,
                );
                let _ = self
                    .handle
                    .send(OutboundFrame {
                        header_json: header,
                        body: Vec::new(),
                    })
                    .await;
            }
            EffectStatusAdmission::Drop => {
                log::warn!(
                    "dropping over-rate effect_status from {} for {}:{}",
                    self.peer().name,
                    effect.incarnation,
                    effect.seq
                );
            }
        }
    }
}

fn effect_status_answer(
    store: &FedStore,
    peer_fp: &str,
    effect: &EffectRef,
    peer_max_body: u64,
) -> (Vec<u8>, Vec<u8>) {
    match store.ledger_lookup_capped(peer_fp, effect, peer_max_body) {
        Ok(CappedLedgerAnswer::Recorded { kind, body }) => {
            let Some(kind) = terminal_kind_from_store(&kind) else {
                log::error!(
                    "ledger row for {}:{} has invalid recorded kind '{kind}'",
                    effect.incarnation,
                    effect.seq
                );
                return busy_effect_status(effect, store.ledger_epoch());
            };
            let (body_omitted, body) = match body {
                CappedLedgerBody::Present(body) => (false, body),
                CappedLedgerBody::Omitted { .. } => (true, Vec::new()),
            };
            let header = effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                store.ledger_epoch(),
                EffectStatusKind::Recorded,
                Some(kind),
                body_omitted,
                true,
            );
            (header, body)
        }
        Ok(CappedLedgerAnswer::NotFound { ledger_complete }) => (
            effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                store.ledger_epoch(),
                EffectStatusKind::NotFound,
                None,
                false,
                ledger_complete,
            ),
            Vec::new(),
        ),
        Ok(CappedLedgerAnswer::Expired) => (
            effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                store.ledger_epoch(),
                EffectStatusKind::Expired,
                None,
                false,
                true,
            ),
            Vec::new(),
        ),
        Err(e) => {
            log::error!(
                "ledger lookup failed for {}:{} from {peer_fp}: {e}",
                effect.incarnation,
                effect.seq
            );
            busy_effect_status(effect, store.ledger_epoch())
        }
    }
}

fn busy_effect_status(effect: &EffectRef, ledger_epoch: &str) -> (Vec<u8>, Vec<u8>) {
    (
        effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            ledger_epoch,
            EffectStatusKind::Busy,
            None,
            false,
            true,
        ),
        Vec::new(),
    )
}

fn terminal_kind_from_store(kind: &str) -> Option<CallFrameKind> {
    match kind {
        "response" => Some(CallFrameKind::Response),
        "error" => Some(CallFrameKind::Error),
        _ => None,
    }
}

/// The re-export provider set: one loopback provider connection per
/// (peer, remote module), reconciled against catalog snapshots (§7.3).
struct ProviderSet {
    shared: Arc<Shared>,
    peer_name: String,
    fingerprint: String,
    session: PeerLinkHandle,
    admission: Arc<PeerAdmission>,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    default_deadline_ms: u64,
    roster: (u64, bool),
    mutating_lane: Arc<Mutex<()>>,
    last_applied_generation: Option<u64>,
    providers: HashMap<String, ProviderEntry>,
    #[cfg(test)]
    after_provider_attached: StdMutex<Option<TestStageWait>>,
    #[cfg(test)]
    after_provider_drain_started: StdMutex<Option<TestStageWait>>,
    #[cfg(test)]
    fake_provider_spawn: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    registration_attempts: std::sync::atomic::AtomicUsize,
}

struct RemovedProviderGuard {
    admission: Arc<PeerAdmission>,
    generation: u64,
    armed: bool,
}

impl RemovedProviderGuard {
    fn new(admission: Arc<PeerAdmission>, generation: u64) -> Self {
        Self {
            admission,
            generation,
            armed: true,
        }
    }

    fn commit(mut self) {
        self.armed = false;
    }
}

impl Drop for RemovedProviderGuard {
    fn drop(&mut self) {
        if self.armed {
            self.admission.force_cancel_provider(self.generation);
            defer_provider_replacement(Arc::clone(&self.admission), self.generation);
        }
    }
}

struct ProviderRegistrationGuard {
    admission: Arc<PeerAdmission>,
    generation: u64,
    task_abort: Option<tokio::task::AbortHandle>,
    committed: bool,
}

impl ProviderRegistrationGuard {
    fn new(admission: Arc<PeerAdmission>, generation: u64) -> Self {
        Self {
            admission,
            generation,
            task_abort: None,
            committed: false,
        }
    }

    fn attach_task(&mut self, task: &tokio::task::JoinHandle<()>) {
        self.task_abort = Some(task.abort_handle());
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ProviderRegistrationGuard {
    fn drop(&mut self) {
        if !self.committed {
            if let Some(task_abort) = self.task_abort.take() {
                self.admission.freeze_provider(self.generation);
                self.admission.force_cancel_provider(self.generation);
                task_abort.abort();
                defer_provider_replacement(Arc::clone(&self.admission), self.generation);
            } else {
                self.admission.abandon_provider(self.generation);
            }
        }
    }
}

struct SpawnedProvider {
    entry: ProviderEntry,
    registration: ProviderRegistrationGuard,
}

struct ProviderTaskTermination {
    admission: Arc<PeerAdmission>,
    generation: u64,
}

impl Drop for ProviderTaskTermination {
    fn drop(&mut self) {
        self.admission.provider_task_terminated(self.generation);
    }
}

struct ProviderServeTask<F> {
    inner: Option<std::pin::Pin<Box<F>>>,
    termination: Option<ProviderTaskTermination>,
}

impl<F> ProviderServeTask<F> {
    fn new(inner: F, termination: ProviderTaskTermination) -> Self {
        Self {
            inner: Some(Box::pin(inner)),
            termination: Some(termination),
        }
    }
}

impl<F: std::future::Future<Output = ()>> std::future::Future for ProviderServeTask<F> {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.inner
            .as_mut()
            .expect("provider task polled after completion")
            .as_mut()
            .poll(context)
    }
}

impl<F> Drop for ProviderServeTask<F> {
    fn drop(&mut self) {
        // Drop the serve future before acknowledging termination to the authority.
        self.inner.take();
        self.termination.take();
    }
}

struct ProviderEntry {
    modules_hash: u64,
    handle: Option<ModuleHandle>,
    task: tokio::task::JoinHandle<()>,
    concurrency: Option<fed_core::catalog::WireConcurrency>,
    tool_modes: HashMap<String, WireExecutionMode>,
    ops_modes: HashMap<String, WireOpKind>,
    authority_generation: u64,
}

impl ProviderSet {
    fn new(
        shared: Arc<Shared>,
        fingerprint: String,
        session: PeerLinkHandle,
        admission: Arc<PeerAdmission>,
        outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
        mutating_lane: Arc<Mutex<()>>,
        peer: &Peer,
    ) -> Self {
        Self {
            peer_name: peer.name.clone(),
            shared,
            fingerprint,
            session,
            admission: Arc::clone(&admission),
            outbound,
            default_deadline_ms: peer.default_deadline_ms,
            roster: (admission.roster_version(), admission.effective_verified()),
            mutating_lane,
            last_applied_generation: None,
            providers: HashMap::new(),
            #[cfg(test)]
            after_provider_attached: StdMutex::new(None),
            #[cfg(test)]
            after_provider_drain_started: StdMutex::new(None),
            #[cfg(test)]
            fake_provider_spawn: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            registration_attempts: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    async fn wait_after_provider_attached(&self) {
        let wait = self
            .after_provider_attached
            .lock()
            .expect("provider attachment hook lock poisoned")
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    #[cfg(test)]
    async fn wait_after_provider_drain_started(&self) {
        let wait = self
            .after_provider_drain_started
            .lock()
            .expect("provider drain hook lock poisoned")
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    async fn invalidate_roster(&mut self, entry: RosterEntry) {
        self.roster = (entry.roster_version, entry.effective_verified());
        self.last_applied_generation = None;
        if !self.roster.1 {
            self.withdraw_all_for_roster().await;
        }
    }

    async fn withdraw_all_for_roster(&mut self) {
        for (id, entry) in self.providers.drain() {
            let generation = entry.authority_generation;
            self.admission.freeze_provider(generation);
            // Membership DRAIN closes the session after the bounded settlement
            // wait. Dropping handles here is only provider withdrawal; unlike
            // catalog replacement, this path never aborts or force-cancels a
            // task that may own a ledgered effect.
            drop(entry.handle);
            if self.admission.provider_has_no_ledgered_work(generation) {
                // With no admitted ledgered work, aborting only the idle provider
                // serve task releases its registration promptly. The guarded
                // path below never aborts a task that owns a ledger effect.
                entry.task.abort();
            }
            drop(entry.task);
            let admission = Arc::clone(&self.admission);
            tokio::spawn(async move {
                admission.wait_provider_fully_quiescent(generation).await;
                let _ = admission.retire_provider(generation);
            });
            log::info!(
                "re-export fed:{}:{id} withdrawn after membership drain",
                self.fingerprint
            );
        }
        self.shared
            .health
            .release_catalog_modules(&self.fingerprint);
    }

    /// Apply one translated snapshot (§7.1 generation rule + §7.3 diff).
    async fn reconcile(&mut self, generation: u64, modules: Vec<RemoteModule>) {
        let roster_version = self.admission.roster_version();
        if roster_version != self.roster.0 {
            self.invalidate_roster(
                self.admission
                    .roster_entry()
                    .unwrap_or_else(|| RosterEntry::local(LocalTrust::Pending, roster_version)),
            )
            .await;
        }
        if let Some(last) = self.last_applied_generation {
            if generation <= last {
                return; // stale snapshot: ignored silently (§7.1)
            }
        }
        let mut reconciliation_succeeded = true;
        let incoming: HashMap<String, &RemoteModule> = modules
            .iter()
            .filter(|module| reexportable(self.roster.1, module))
            .map(|module| (module.module_id.clone(), module))
            .collect();
        let manifest_bytes =
            match translated_manifest_bytes(&self.fingerprint, incoming.values().copied()) {
                Ok(bytes) => bytes,
                Err(error) => {
                    log::error!(
                        "translated manifest serialization failed for peer {}: {error}",
                        self.fingerprint
                    );
                    usize::MAX
                }
            };
        if manifest_bytes > CLASS_B_MANIFEST_BYTES_PER_PEER {
            let violation = CatalogCapViolation {
                dimension: "translated_manifest_bytes",
                observed: manifest_bytes,
                limit: CLASS_B_MANIFEST_BYTES_PER_PEER,
            };
            let reason = format!("catalog_local_refusal:{violation}");
            self.shared
                .health
                .set_catalog_refusal(&self.peer_name, Some(reason.clone()));
            log::warn!("peer {} catalog locally refused: {reason}", self.peer_name);
            return;
        }
        let catalog_reservation = match self
            .shared
            .health
            .reserve_catalog_modules(&self.fingerprint, incoming.len())
        {
            Ok(reservation) => reservation,
            Err(violation) => {
                let reason = format!("catalog_local_refusal:{violation}");
                self.shared
                    .health
                    .set_catalog_refusal(&self.peer_name, Some(reason.clone()));
                log::warn!("peer {} catalog locally refused: {reason}", self.peer_name);
                return;
            }
        };

        // Removed modules → GOODBYE (drop the provider connection).
        let removed: Vec<String> = self
            .providers
            .keys()
            .filter(|id| !incoming.contains_key(*id))
            .cloned()
            .collect();
        for id in removed {
            let generation = self.providers[&id].authority_generation;
            let handoff = RemovedProviderGuard::new(Arc::clone(&self.admission), generation);
            let entry = self
                .providers
                .remove(&id)
                .expect("removed provider must still be present");
            self.drain_provider(&id, entry, "module gone").await;
            handoff.commit();
            log::info!(
                "re-export fed:{}:{id} withdrawn (module gone)",
                self.fingerprint
            );
        }

        for (id, module) in incoming {
            let hash = module_hash(module);
            match self.providers.get(&id) {
                Some(entry)
                    if provider_snapshot_unchanged(
                        entry.modules_hash,
                        &entry.tool_modes,
                        &entry.ops_modes,
                        hash,
                        module,
                    ) =>
                {
                    continue;
                }
                Some(entry)
                    if module.concurrency == entry.concurrency
                        && provider_modes_unchanged(
                            &entry.tool_modes,
                            &entry.ops_modes,
                            module,
                        ) =>
                {
                    // Mutable descriptions/schema can update in place only while every
                    // captured tool and management-operation mutability stays unchanged.
                    let provides = reexport_manifest(&self.fingerprint, module).provides;
                    match entry
                        .handle
                        .as_ref()
                        .expect("registered provider must have a module handle")
                        .catalog_update(provides)
                        .await
                    {
                        Ok(()) => {
                            self.providers.get_mut(&id).unwrap().modules_hash = hash;
                            continue;
                        }
                        Err(e) => {
                            log::warn!(
                                "catalog.update for fed:{}:{id} failed ({e}); re-HELLO",
                                self.fingerprint
                            );
                            // fall through to drain + re-HELLO
                        }
                    }
                }
                _ => {}
            }
            // New module, frozen-field change, mutability reclassification, or
            // update failure: freeze the old generation before re-registering.
            if let Some(generation) = self
                .providers
                .get(&id)
                .map(|entry| entry.authority_generation)
            {
                let handoff = RemovedProviderGuard::new(Arc::clone(&self.admission), generation);
                let old = self
                    .providers
                    .remove(&id)
                    .expect("replacement provider must still be present");
                let drained = self
                    .drain_provider(&id, old, "catalog re-registration")
                    .await;
                handoff.commit();
                if !drained {
                    log::warn!(
                        "re-export fed:{}:{id} remains deferred until old-generation recovery quiesces",
                        self.fingerprint
                    );
                    continue;
                }
            }
            match self.spawn_provider(&id, module).await {
                Ok(spawned) => {
                    self.providers.insert(id, spawned.entry);
                    spawned.registration.commit();
                }
                Err(e) => {
                    reconciliation_succeeded = false;
                    log::error!(
                        "re-export provider fed:{}:{id} failed to register: {e}",
                        self.fingerprint
                    );
                }
            }
        }
        catalog_reservation.commit(self.providers.len());
        self.shared
            .health
            .set_catalog_refusal(&self.peer_name, None);
        if reconciliation_succeeded {
            self.last_applied_generation = Some(generation);
        }
    }

    /// Register one `fed:<fp>:<module>` provider connection.
    async fn spawn_provider(
        &self,
        remote_id: &str,
        module: &RemoteModule,
    ) -> Result<SpawnedProvider, String> {
        let manifest = reexport_manifest(&self.fingerprint, module);
        let (tool_modes, ops_modes) = provider_modes(module);
        let local_membership_generation = self
            .admission
            .local_membership
            .gate_with_barrier()
            .generation;
        let Some(authority_generation) = self.admission.try_register_provider() else {
            return Err("local membership refused provider registration".to_string());
        };
        #[cfg(test)]
        self.registration_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut registration =
            ProviderRegistrationGuard::new(Arc::clone(&self.admission), authority_generation);
        if !self.admission.activate_provider(authority_generation) {
            return Err("peer authority refused provider activation".to_string());
        }
        #[cfg(test)]
        if self
            .fake_provider_spawn
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let termination = ProviderTaskTermination {
                admission: Arc::clone(&self.admission),
                generation: authority_generation,
            };
            let task = tokio::spawn(ProviderServeTask::new(
                std::future::pending::<()>(),
                termination,
            ));
            registration.attach_task(&task);
            self.wait_after_provider_attached().await;
            if !self
                .admission
                .local_membership
                .valid_for(local_membership_generation)
            {
                return Err("local membership changed during provider activation".to_string());
            }
            return Ok(SpawnedProvider {
                entry: ProviderEntry {
                    modules_hash: module_hash(module),
                    handle: None,
                    task,
                    concurrency: module.concurrency,
                    tool_modes,
                    ops_modes,
                    authority_generation,
                },
                registration,
            });
        }

        let handler = ReexportHandler {
            session: self.session.clone(),
            admission: Arc::clone(&self.admission),
            health: Arc::clone(&self.shared.health),
            peer_name: self.peer_name.clone(),
            outbound: Arc::clone(&self.outbound),
            store: Arc::clone(&self.shared.store),
            peer_fp: self.fingerprint.clone(),
            remote_module: remote_id.to_string(),
            route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
            tool_modes: tool_modes.clone(),
            ops_modes: ops_modes.clone(),
            mutating_lane: Arc::clone(&self.mutating_lane),
            deadline_ms: self.default_deadline_ms,
            provider_generation: authority_generation,
            #[cfg(test)]
            metadata_parse_count: AtomicU64::new(0),
        };

        let (handle, serve_future) =
            match serve_with_handle(&self.shared.connection_file, manifest, handler).await {
                Ok(provider) => provider,
                Err(error) => return Err(error.to_string()),
            };
        if !self
            .admission
            .local_membership
            .valid_for(local_membership_generation)
        {
            return Err("local membership changed during provider activation".to_string());
        }
        let termination = ProviderTaskTermination {
            admission: Arc::clone(&self.admission),
            generation: authority_generation,
        };
        let task = tokio::spawn(ProviderServeTask::new(
            async move {
                if let Err(e) = serve_future.await {
                    log::warn!("re-export provider serve loop ended: {e}");
                }
            },
            termination,
        ));
        registration.attach_task(&task);
        #[cfg(test)]
        self.wait_after_provider_attached().await;
        log::info!("re-export fed:{}:{remote_id} registered", self.fingerprint);
        Ok(SpawnedProvider {
            entry: ProviderEntry {
                modules_hash: module_hash(module),
                handle: Some(handle),
                task,
                concurrency: module.concurrency,
                tool_modes,
                ops_modes,
                authority_generation,
            },
            registration,
        })
    }

    async fn drain_provider(&self, remote_id: &str, entry: ProviderEntry, reason: &str) -> bool {
        let generation = entry.authority_generation;
        let graceful_deadline = Instant::now() + PROVIDER_DRAIN_DEADLINE;
        self.admission.freeze_provider(generation);

        // Freeze time anchors the absolute drain deadline. Task abort is only a
        // request; the task-owned Drop acknowledgement records actual teardown.
        drop(entry.handle);
        entry.task.abort();
        drop(entry.task);
        #[cfg(test)]
        self.wait_after_provider_drain_started().await;
        let force_cancelled = drain_provider_requests(
            &self.admission,
            generation,
            graceful_deadline,
            PROVIDER_FORCE_CANCEL_SETTLE_BUDGET,
        )
        .await;
        if force_cancelled.is_none() {
            defer_provider_replacement(Arc::clone(&self.admission), generation);
            return false;
        }
        if force_cancelled == Some(true) {
            log::warn!(
                "re-export fed:{}:{remote_id} drain deadline elapsed during {reason}; accepted handlers were force-cancelled",
                self.fingerprint
            );
        }
        self.admission.retire_provider(generation)
    }

    async fn teardown_all(&mut self) {
        for (id, entry) in self.providers.drain() {
            let generation = entry.authority_generation;
            self.admission.freeze_provider(generation);
            self.admission.force_cancel_provider(generation);
            entry.task.abort();
            drop(entry.task);
            drop(entry.handle);
            let admission = Arc::clone(&self.admission);
            tokio::spawn(async move {
                admission.wait_provider_fully_quiescent(generation).await;
                let _ = admission.retire_provider(generation);
            });
            log::info!(
                "re-export fed:{}:{id} torn down (session loss)",
                self.fingerprint
            );
        }
        self.last_applied_generation = None;
        self.shared
            .health
            .release_catalog_modules(&self.fingerprint);
    }
}

#[cfg(test)]
async fn drain_provider_generation(
    admission: &Arc<PeerAdmission>,
    generation: u64,
    task: tokio::task::JoinHandle<()>,
    graceful_deadline: Instant,
    forced_budget: Duration,
) -> Option<bool> {
    task.abort();
    drop(task);
    drain_provider_requests(admission, generation, graceful_deadline, forced_budget).await
}

/// Wait for accepted handlers and mutation guards to drain. `None` means a
/// force-cancel request did not reach observable quiescence within the bounded
/// acknowledgement budget, so the caller must defer fresh-provider exposure.
fn defer_provider_replacement(admission: Arc<PeerAdmission>, generation: u64) {
    tokio::spawn(async move {
        admission.wait_provider_fully_quiescent(generation).await;
        if admission.retire_provider(generation) {
            // Fence only after retirement. The next session's catalog replay can
            // then activate instead of being consumed by the draining generation.
            admission.close("provider drain quiesced; catalog replay required");
        }
    });
}

async fn drain_provider_requests(
    admission: &Arc<PeerAdmission>,
    generation: u64,
    graceful_deadline: Instant,
    forced_budget: Duration,
) -> Option<bool> {
    if tokio::time::timeout_at(
        graceful_deadline.into(),
        admission.wait_provider_fully_quiescent(generation),
    )
    .await
    .is_ok()
    {
        return Some(false);
    }
    admission.force_cancel_provider(generation);
    tokio::time::timeout(
        forced_budget,
        admission.wait_provider_fully_quiescent(generation),
    )
    .await
    .ok()
    .map(|()| true)
}

fn provider_modes(
    module: &RemoteModule,
) -> (
    HashMap<String, WireExecutionMode>,
    HashMap<String, WireOpKind>,
) {
    let tool_modes = module
        .tools
        .iter()
        .map(|tool| (tool.name.clone(), tool.execution_mode))
        .collect();
    let ops_modes = module
        .management
        .as_ref()
        .map(|management| {
            management
                .operations
                .iter()
                .map(|operation| (operation.name.clone(), operation.kind))
                .collect()
        })
        .unwrap_or_default();
    (tool_modes, ops_modes)
}

fn provider_snapshot_unchanged(
    old_hash: u64,
    old_tool_modes: &HashMap<String, WireExecutionMode>,
    old_ops_modes: &HashMap<String, WireOpKind>,
    new_hash: u64,
    module: &RemoteModule,
) -> bool {
    old_hash == new_hash && provider_modes_unchanged(old_tool_modes, old_ops_modes, module)
}

fn provider_modes_unchanged(
    old_tool_modes: &HashMap<String, WireExecutionMode>,
    old_ops_modes: &HashMap<String, WireOpKind>,
    module: &RemoteModule,
) -> bool {
    let (tool_modes, ops_modes) = provider_modes(module);
    *old_tool_modes == tool_modes && *old_ops_modes == ops_modes
}

fn module_hash(module: &RemoteModule) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    module.module_id.hash(&mut hasher);
    module.module_version.hash(&mut hasher);
    if !module.tools.is_empty() {
        format!("{:?}", module.concurrency).hash(&mut hasher);
        for tool in &module.tools {
            tool.name.hash(&mut hasher);
            tool.description.hash(&mut hasher);
            format!("{:?}", tool.execution_mode).hash(&mut hasher);
            tool.schema.to_string().hash(&mut hasher);
        }
    }
    if let Some(management) = module.management.as_ref() {
        for operation in &management.operations {
            operation.name.hash(&mut hasher);
            format!("{:?}", operation.kind).hash(&mut hasher);
        }
        management.config_schema.to_string().hash(&mut hasher);
    }
    hasher.finish()
}

// Decode only the routing field while `IgnoredAny` validates and discards every
// other value. The custom visitor also preserves serde_json::Value's last-key-wins
// behavior without constructing an owned tree for arguments.
#[derive(Default)]
struct OriginCallMetadata {
    call_name: Option<String>,
    #[cfg(test)]
    ignored_top_level_values: usize,
    #[cfg(test)]
    owned_name_bytes: usize,
}

struct OriginCallMetadataSeed<'a> {
    name_field: &'a str,
}

impl<'de> DeserializeSeed<'de> for OriginCallMetadataSeed<'_> {
    type Value = OriginCallMetadata;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(OriginCallMetadataVisitor {
            name_field: self.name_field,
        })
    }
}

struct OriginCallMetadataVisitor<'a> {
    name_field: &'a str,
}

impl<'de> Visitor<'de> for OriginCallMetadataVisitor<'_> {
    type Value = OriginCallMetadata;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON object containing outbound call metadata")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut metadata = OriginCallMetadata::default();
        while let Some(is_name_field) = map.next_key_seed(OriginCallFieldSeed {
            name_field: self.name_field,
        })? {
            if is_name_field {
                metadata.call_name = map.next_value_seed(OriginCallNameSeed)?;
                #[cfg(test)]
                {
                    metadata.owned_name_bytes = metadata.call_name.as_ref().map_or(0, String::len);
                }
            } else {
                map.next_value::<IgnoredAny>()?;
                #[cfg(test)]
                {
                    metadata.ignored_top_level_values += 1;
                }
            }
        }
        Ok(metadata)
    }
}

struct OriginCallFieldSeed<'a> {
    name_field: &'a str,
}

impl<'de> DeserializeSeed<'de> for OriginCallFieldSeed<'_> {
    type Value = bool;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_identifier(OriginCallFieldVisitor {
            name_field: self.name_field,
        })
    }
}

struct OriginCallFieldVisitor<'a> {
    name_field: &'a str,
}

impl Visitor<'_> for OriginCallFieldVisitor<'_> {
    type Value = bool;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON object member name")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(value == self.name_field)
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(value == self.name_field)
    }
}

struct OriginCallNameSeed;

impl<'de> DeserializeSeed<'de> for OriginCallNameSeed {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(OriginCallNameVisitor)
    }
}

struct OriginCallNameVisitor;

impl<'de> Visitor<'de> for OriginCallNameVisitor {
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
        A: SeqAccess<'de>,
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

fn parse_origin_call_metadata(body: &[u8], name_field: &str) -> OriginCallMetadata {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let parsed = OriginCallMetadataSeed { name_field }
        .deserialize(&mut deserializer)
        .and_then(|metadata| {
            deserializer.end()?;
            Ok(metadata)
        });
    parsed.unwrap_or_default()
}

/// The ModuleHandler for one re-export provider: a local consumer's request
/// on `fed:<fp>:<module>` becomes an outbound `call` (§8.1).
struct ReexportHandler {
    session: PeerLinkHandle,
    admission: Arc<PeerAdmission>,
    health: Arc<HealthState>,
    peer_name: String,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    store: Arc<FedStore>,
    peer_fp: String,
    remote_module: String,
    /// Surface kind keyed by the loopback route channel selected by the local daemon.
    route_surfaces: Arc<StdMutex<HashMap<u16, CallSurfaceKind>>>,
    /// Execution modes for re-exported tool calls, copied from the peer's
    /// translated export snapshot.
    tool_modes: HashMap<String, WireExecutionMode>,
    /// Operation kinds for re-exported management calls, copied from the
    /// peer's translated export snapshot.
    ops_modes: HashMap<String, WireOpKind>,
    mutating_lane: Arc<Mutex<()>>,
    deadline_ms: u64,
    provider_generation: u64,
    #[cfg(test)]
    metadata_parse_count: AtomicU64,
}

impl ReexportHandler {
    fn bind_surface(
        &self,
        channel: u16,
        target: &subc_protocol::RouteTarget,
    ) -> Result<(), &'static str> {
        let surface = match target {
            subc_protocol::RouteTarget::ToolProvider { .. } => CallSurfaceKind::Tool,
            subc_protocol::RouteTarget::ManagementSurface { .. } => CallSurfaceKind::Management,
            subc_protocol::RouteTarget::InternalService { .. } => {
                return Err("re-export providers do not serve internal-service routes")
            }
        };
        self.route_surfaces
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(channel, surface);
        Ok(())
    }

    fn surface_for_channel(&self, channel: u16) -> Option<CallSurfaceKind> {
        self.route_surfaces
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&channel)
            .copied()
    }

    #[cfg(test)]
    async fn handle_request(
        &self,
        cancellation: CancellationToken,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        let surface_kind = if self.tool_modes.is_empty() && !self.ops_modes.is_empty() {
            CallSurfaceKind::Management
        } else {
            CallSurfaceKind::Tool
        };
        self.handle_request_with_provider(cancellation, surface_kind, body, None, None)
            .await
    }

    async fn handle_request_with_provider(
        &self,
        cancellation: CancellationToken,
        surface_kind: CallSurfaceKind,
        body: Vec<u8>,
        provider_generation: Option<u64>,
        provider_facts: Option<SessionFacts>,
    ) -> subc_client_rs::HandlerOutcome {
        let (call_name, mutating) = self.origin_call_mutability(surface_kind, &body);
        let mut mutation = if mutating {
            self.session.notify_demand();
            match self
                .admission
                .begin_mutation(Arc::clone(&self.mutating_lane), provider_generation)
                .await
            {
                Ok(admission) => Some(admission),
                Err(MutationAdmissionError::Busy) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_busy".to_string(),
                        message: "peer mutation admission queue is full".to_string(),
                    };
                }
                Err(MutationAdmissionError::Closed) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_partition".to_string(),
                        message: "peer has no mutation-capable session".to_string(),
                    };
                }
                Err(MutationAdmissionError::Suspended) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: fed_core::rdv::FED_SUSPENDED_TERMINAL.to_string(),
                        message: "peer membership is suspended".to_string(),
                    };
                }
                Err(MutationAdmissionError::Tombstoned) => {
                    return subc_client_rs::HandlerOutcome::Error {
                        code: "fed_tombstoned".to_string(),
                        message: "peer admission was revoked".to_string(),
                    };
                }
            }
        } else {
            None
        };
        let facts = mutation
            .as_ref()
            .map(|admission| admission.facts.clone())
            .or(provider_facts)
            .or_else(|| self.admission.pure_facts());
        let Some(facts) = facts else {
            if let Some(admission) = mutation.as_mut() {
                admission.guard.commit_failed();
            }
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: "session to peer is down".to_string(),
            };
        };
        if body.len() as u64 > facts.peer_max_body {
            if let Some(admission) = mutation.as_mut() {
                admission.guard.commit_failed();
            }
            return Self::body_too_large(body.len(), facts.peer_max_body);
        }
        if mutating && !facts.peer_effects_v1 {
            if let Some(admission) = mutation.as_mut() {
                admission.guard.commit_failed();
            }
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_effects_unsupported".to_string(),
                message: "peer did not negotiate effects-v1 for a mutating federated call"
                    .to_string(),
            };
        }

        let seq = match self.store.next_seq() {
            Ok(sequence) => sequence,
            Err(error) => {
                if let Some(admission) = mutation.as_mut() {
                    admission.guard.commit_failed();
                }
                log::error!("seq mint failed: {error}");
                return subc_client_rs::HandlerOutcome::Error {
                    code: "fed_internal".to_string(),
                    message: "effect id mint failed".to_string(),
                };
            }
        };
        let effect = EffectRef {
            incarnation: self.store.incarnation().to_string(),
            seq,
        };
        if let Some(admission) = mutation.as_mut() {
            admission.guard.set_effect(effect.clone());
            if let Err(error) = self.store.send_log_intent(
                &self.peer_fp,
                &facts.peer_incarnation,
                &facts.peer_ledger_epoch,
                &effect,
                &self.remote_module,
                call_name.as_deref().unwrap_or(""),
            ) {
                admission.guard.commit_failed();
                log::error!("send-log intent failed: {error}");
                return subc_client_rs::HandlerOutcome::Error {
                    code: "fed_internal".to_string(),
                    message: "send-log intent failed".to_string(),
                };
            }
            #[cfg(any(test, feature = "fault-hooks"))]
            self.store
                .fault_hooks()
                .check(FaultPoint::AfterIntentFsyncBeforeSend);
            if !admission.guard.commit_succeeded() {
                return self.ambiguous_error(
                    true,
                    &effect,
                    "fed_partition",
                    "session changed while the durable intent was committing",
                );
            }
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.outbound.lock().await.insert(
            effect.clone(),
            OutboundEffect {
                peer_fp: self.peer_fp.clone(),
                reply: reply_tx,
                mutating,
            },
        );
        let watermark = if mutating {
            match self.store.send_log_settled_watermark(&self.peer_fp) {
                Ok(watermark) => watermark,
                Err(error) => {
                    log::error!("send-log watermark read failed: {error}");
                    None
                }
            }
        } else {
            None
        };
        let surface = match surface_kind {
            CallSurfaceKind::Tool => CallSurface::Tool,
            CallSurfaceKind::Management => CallSurface::Management,
        };
        let header = call_header(
            &effect.incarnation,
            effect.seq,
            &self.remote_module,
            Some(&surface),
            facts.peer_effects_v1.then_some(mutating),
            watermark.as_ref(),
            self.deadline_ms,
        );
        let transmit_token = if let Some(admission) = mutation.as_mut() {
            #[cfg(any(test, feature = "fault-hooks"))]
            self.store
                .fault_hooks()
                .check(FaultPoint::BeforeTransmitTokenMint);
            match admission.guard.transmit_token() {
                Ok(token) => Some(token),
                Err(error) => {
                    let message = error.message();
                    admission.guard.handoff(message);
                    self.outbound.lock().await.remove(&effect);
                    return self.ambiguous_error(true, &effect, "fed_partition", message);
                }
            }
        } else {
            None
        };
        let frame = OutboundFrame {
            header_json: header,
            body,
        };
        let (send_result, exact_session) = match transmit_token {
            Some(token) => match token
                .send(frame, Duration::from_millis(self.deadline_ms))
                .await
            {
                Ok(session) => (Ok(()), Some(session)),
                Err(_) => (Err(PeerLinkSendError::Closed), None),
            },
            None => (
                self.session
                    .send_with_deadline(frame, Duration::from_millis(self.deadline_ms))
                    .await,
                None,
            ),
        };
        if let Err(error) = send_result {
            if let Some(admission) = mutation.as_mut() {
                admission
                    .guard
                    .handoff("exact session write did not complete");
            }
            self.outbound.lock().await.remove(&effect);
            let (code, message) = match error {
                PeerLinkSendError::Closed => ("fed_partition", "session to peer is down"),
                PeerLinkSendError::Busy => {
                    ("fed_busy", "peer reconnect queue is full or timed out")
                }
            };
            return self.ambiguous_error(mutating, &effect, code, message);
        }
        #[cfg(any(test, feature = "fault-hooks"))]
        if mutating {
            self.store
                .fault_hooks()
                .check(FaultPoint::AfterTransmitBeforeOutcome);
        }
        self.await_outcome(
            effect,
            mutating,
            reply_rx,
            cancellation,
            mutation.as_mut(),
            exact_session,
        )
        .await
    }

    async fn handle_bound_request(
        &self,
        channel: u16,
        cancellation: CancellationToken,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        let Some(surface_kind) = self.surface_for_channel(channel) else {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_bad_route".to_string(),
                message: "re-export route channel has no bound call surface".to_string(),
            };
        };
        self.handle_provider_request(cancellation, surface_kind, body)
            .await
    }

    async fn handle_provider_request(
        &self,
        cancellation: CancellationToken,
        surface_kind: CallSurfaceKind,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        let Some(permit) = self.admission.handler_permit(self.provider_generation) else {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: "re-export provider generation is not active".to_string(),
            };
        };
        let force_cancel = permit.force_cancel.clone();
        let facts = permit.facts.clone();
        tokio::select! {
            biased;
            () = force_cancel.cancelled() => subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: "re-export provider generation was force-cancelled during drain".to_string(),
            },
            outcome = async {
                if body.len() as u64 > facts.peer_max_body {
                    return Self::body_too_large(body.len(), facts.peer_max_body);
                }
                self.handle_request_with_provider(
                    cancellation,
                    surface_kind,
                    body,
                    Some(permit.provider_generation),
                    Some(facts),
                ).await
            } => outcome,
        }
    }

    fn body_too_large(body_len: usize, peer_max_body: u64) -> subc_client_rs::HandlerOutcome {
        subc_client_rs::HandlerOutcome::Error {
            code: "fed_body_too_large".to_string(),
            message: format!(
                "call body ({body_len} bytes) exceeds the peer's advertised cap ({peer_max_body})"
            ),
        }
    }

    fn origin_call_mutability(
        &self,
        surface_kind: CallSurfaceKind,
        body: &[u8],
    ) -> (Option<String>, bool) {
        #[cfg(test)]
        self.metadata_parse_count.fetch_add(1, Ordering::Relaxed);
        let name_field = match surface_kind {
            CallSurfaceKind::Tool => "name",
            CallSurfaceKind::Management => "method",
        };
        let call_name = parse_origin_call_metadata(body, name_field).call_name;
        let mutating = match surface_kind {
            CallSurfaceKind::Tool => call_name
                .as_ref()
                .and_then(|name| self.tool_modes.get(name))
                .is_some_and(|mode| {
                    matches!(
                        mode,
                        WireExecutionMode::Mutating | WireExecutionMode::Unfenceable
                    )
                }),
            CallSurfaceKind::Management => call_name
                .as_ref()
                .and_then(|name| self.ops_modes.get(name))
                .is_some_and(|kind| matches!(kind, WireOpKind::Mutate)),
        };
        // Unknown or unparsable call names are not a security decision here: the
        // serving side is authoritative for exposure and body validation. The
        // origin lookup only decides whether to trigger its send-log ledger.
        (call_name, mutating)
    }

    async fn await_outcome(
        &self,
        effect: EffectRef,
        mutating: bool,
        mut reply_rx: oneshot::Receiver<OutboundReply>,
        cancellation: CancellationToken,
        mut mutation: Option<&mut MutationAdmission>,
        exact_session: Option<ExactSession>,
    ) -> subc_client_rs::HandlerOutcome {
        let backstop = sleep(Duration::from_millis(self.deadline_ms) + Duration::from_secs(5));
        tokio::pin!(backstop);
        let mut cancel_sent = false;
        loop {
            tokio::select! {
                result = &mut reply_rx => {
                    let reply = match result {
                        Ok(reply) => reply,
                        Err(_) => {
                            if let Some(admission) = mutation.as_mut() {
                                admission.guard.handoff("session lost before terminal");
                            }
                            return self.ambiguous_error(mutating, &effect, "fed_partition", "session lost before terminal");
                        }
                    };
                    return match reply {
                        OutboundReply::Terminal(terminal) => {
                            #[cfg(any(test, feature = "fault-hooks"))]
                            self.store
                                .fault_hooks()
                                .check(FaultPoint::AfterTerminalReceivedBeforeOriginSettle);
                            if let Some(admission) = mutation.as_mut() {
                                if let Err(error) = self.settle_terminal(&effect, &terminal, &mut admission.guard).await {
                                    return error;
                                }
                            }
                            terminal_to_handler_outcome(terminal)
                        }
                        OutboundReply::Recovery(settlement) => {
                            let admission = mutation
                                .as_mut()
                                .expect("only mutating waiters receive recovery settlements");
                            admission.guard.accept_recovery_settlement();
                            match settlement {
                                RecoverySettlement::Recorded { kind, body } => {
                                    terminal_to_handler_outcome(OutboundTerminal {
                                        kind,
                                        body,
                                        body_omitted: false,
                                    })
                                }
                                RecoverySettlement::NotSent => self.ambiguous_error(
                                    true,
                                    &effect,
                                    "fed_not_sent",
                                    "recovery proved the call was not sent",
                                ),
                                RecoverySettlement::Ambiguous => self.ambiguous_error(
                                    true,
                                    &effect,
                                    "fed_dispatch_ambiguous",
                                    "recovery could not prove the dispatch outcome",
                                ),
                            }
                        }
                        OutboundReply::LocalError(error_body) => {
                            if let Some(admission) = mutation.as_mut() {
                                admission.guard.handoff("local session error before terminal");
                            }
                            self.ambiguous_error(mutating, &effect, &error_body.code, &error_body.message)
                        }
                    };
                }
                () = cancellation.cancelled(), if !cancel_sent => {
                    cancel_sent = true;
                    let cancel = OutboundFrame {
                        header_json: call_cancel_header(&effect.incarnation, effect.seq),
                        body: Vec::new(),
                    };
                    if let Some(session) = exact_session.as_ref() {
                        let _ = session.send(cancel).await;
                    } else {
                        let _ = self.session.send(cancel).await;
                    }
                    if !mutating {
                        self.outbound.lock().await.remove(&effect);
                        return subc_client_rs::HandlerOutcome::Error {
                            code: "fed_cancelled".to_string(),
                            message: "cancelled by local consumer".to_string(),
                        };
                    }
                }
                () = &mut backstop => {
                    if let Some(admission) = mutation.as_mut() {
                        admission.guard.handoff("no terminal arrived before ambiguity backstop");
                    }
                    self.outbound.lock().await.remove(&effect);
                    return self.ambiguous_error(mutating, &effect, "fed_deadline", "no terminal from serving peer within deadline");
                }
            }
        }
    }

    fn nonsettling_terminal(terminal: &OutboundTerminal) -> Option<(String, String)> {
        if terminal.body_omitted {
            return Some((
                "fed_dispatch_ambiguous".to_string(),
                "peer replay omitted the terminal body".to_string(),
            ));
        }
        if terminal.kind != CallFrameKind::Error {
            return None;
        }
        let error = serde_json::from_slice::<subc_protocol::ErrorBody>(&terminal.body).ok()?;
        matches!(
            error.code.as_str(),
            "fed_deadline"
                | "fed_cancelled"
                | "fed_shutdown"
                | "fed_dispatch_ambiguous"
                | fed_core::rdv::FED_SUSPENDED_TERMINAL
        )
        .then(|| (error.code, error.message))
    }

    fn ledgered_terminal_disposition(
        effect: &EffectRef,
        terminal: &OutboundTerminal,
    ) -> LedgeredTerminalDisposition {
        if terminal.kind != CallFrameKind::Error {
            return LedgeredTerminalDisposition::Recorded;
        }
        let error = match serde_json::from_slice::<subc_protocol::ErrorBody>(&terminal.body) {
            Ok(error) => error,
            Err(error) => {
                log::warn!(
                    "peer returned an undecodable error terminal for ledgered effect {}:{}; settling ambiguous: {error}",
                    effect.incarnation,
                    effect.seq
                );
                return LedgeredTerminalDisposition::Ambiguous;
            }
        };
        match error.code.as_str() {
            "fed_body_too_large" => LedgeredTerminalDisposition::Recorded,
            // Unreachable through `settle_terminal`, which is the only
            // production caller: `nonsettling_terminal` lists this same code and
            // returns before the disposition is consulted, so the advisory path
            // fences the generation and hands off to recovery instead. Kept
            // because the two lists are maintained separately and this classifier
            // is public enough to be called directly -- and because Ambiguous is
            // the only safe answer if that ordering ever changes. Collapsing it
            // to NotSent would tell the origin a possibly-executed mutation was
            // never sent, which is the double-execution direction.
            fed_core::rdv::FED_SUSPENDED_TERMINAL => LedgeredTerminalDisposition::Ambiguous,
            "fed_not_exposed"
            | "fed_unknown_module"
            | "fed_bad_call"
            | "fed_busy"
            | "fed_duplicate_effect"
            | "fed_ledger_full"
            | "fed_target_unavailable"
            | "fed_internal" => LedgeredTerminalDisposition::NotSent,
            "fed_seq_fenced" | "fed_outcome_expired" => LedgeredTerminalDisposition::Ambiguous,
            code if !code.starts_with("fed_") => LedgeredTerminalDisposition::Recorded,
            code => {
                log::warn!(
                    "peer returned unrecognized federation error terminal {code} for ledgered effect {}:{}; settling ambiguous",
                    effect.incarnation,
                    effect.seq
                );
                LedgeredTerminalDisposition::Ambiguous
            }
        }
    }

    async fn settle_terminal(
        &self,
        effect: &EffectRef,
        terminal: &OutboundTerminal,
        guard: &mut MutationGuard,
    ) -> Result<(), subc_client_rs::HandlerOutcome> {
        if let Some((code, message)) = Self::nonsettling_terminal(terminal) {
            self.health
                .set_gate_closed(&self.peer_name, "peer returned a non-settling terminal");
            self.admission
                .fence_generation(guard.generation(), "peer returned a non-settling terminal");
            guard.handoff("non-settling terminal requires recovery");
            return Err(self.ambiguous_error(true, effect, &code, &message));
        }
        #[cfg(any(test, feature = "fault-hooks"))]
        self.store
            .fault_hooks()
            .check(FaultPoint::AfterTerminalBeforeSettle);
        let disposition = Self::ledgered_terminal_disposition(effect, terminal);
        let transition = match disposition {
            LedgeredTerminalDisposition::Recorded => {
                self.store
                    .send_log_settle(effect, terminal.kind.as_str(), &terminal.body)
            }
            LedgeredTerminalDisposition::NotSent => {
                self.store.send_log_settle_state(effect, "not_sent")
            }
            LedgeredTerminalDisposition::Ambiguous => {
                self.store.send_log_settle_state(effect, "ambiguous")
            }
        };
        match transition {
            Ok(SettlementTransition::Applied) => match disposition {
                LedgeredTerminalDisposition::Recorded => self
                    .admission
                    .record_origin_terminal(effect, terminal.body.len() as u64),
                LedgeredTerminalDisposition::NotSent | LedgeredTerminalDisposition::Ambiguous => {
                    self.admission.release_origin_reservation(effect)
                }
            },
            Ok(SettlementTransition::AlreadyTerminal(_)) => {
                self.admission.release_origin_reservation(effect);
            }
            Ok(SettlementTransition::Conflict) => {
                guard.handoff("durable terminal conflicted with an existing settlement");
                return Err(self.ambiguous_error(
                    true,
                    effect,
                    "fed_internal",
                    "send-log settlement conflicted before the terminal could be returned",
                ));
            }
            Err(error) => {
                guard.handoff("durable terminal settlement failed");
                log::error!("send-log settle failed: {error}");
                return Err(self.ambiguous_error(
                    true,
                    effect,
                    "fed_internal",
                    "send-log settle failed before the terminal could be returned",
                ));
            }
        }
        // Disarm before watermark publication performs an await.
        let generation = guard.generation();
        guard.disarm();
        match self.store.send_log_settled_watermark(&self.peer_fp) {
            Ok(Some(watermark)) => {
                if let Some(session) = self.admission.current_exact_session(generation) {
                    let _ = session.set_watermark(watermark).await;
                }
            }
            Ok(None) => {}
            Err(error) => log::error!("send-log watermark advance failed: {error}"),
        }
        Ok(())
    }

    fn ambiguous_error(
        &self,
        include_effect: bool,
        effect: &EffectRef,
        code: &str,
        message: &str,
    ) -> subc_client_rs::HandlerOutcome {
        let message = if include_effect {
            with_effect_suffix(message, effect)
        } else {
            message.to_string()
        };
        subc_client_rs::HandlerOutcome::Error {
            code: code.to_string(),
            message,
        }
    }
}

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for ReexportHandler {
    async fn handle(
        &self,
        ctx: subc_client_rs::RequestCtx,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        self.handle_bound_request(ctx.route_handle().channel, ctx.cancellation_token(), body)
            .await
    }

    async fn on_bind(
        &self,
        request: &subc_client_rs::RouteBindRequest,
    ) -> subc_client_rs::BindDecision {
        if !self.admission.local_membership.allows_new() {
            return subc_client_rs::BindDecision::reject(
                FED_SUSPENDED_BYE,
                "local membership is suspended",
            );
        }
        match self.bind_surface(request.handle.channel, &request.target) {
            Ok(()) => subc_client_rs::BindDecision::accept(),
            Err(message) => subc_client_rs::BindDecision::reject("fed_bad_route", message),
        }
    }

    async fn on_bound(&self, handle: &subc_client_rs::RouteHandle) {
        if self.surface_for_channel(handle.channel).is_none() {
            log::error!(
                "re-export route channel {} completed binding without a call surface",
                handle.channel
            );
        }
    }

    async fn on_route_gone(&self, handle: &subc_client_rs::RouteHandle) {
        self.route_surfaces
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&handle.channel);
    }
}

fn terminal_to_handler_outcome(terminal: OutboundTerminal) -> subc_client_rs::HandlerOutcome {
    match terminal.kind {
        CallFrameKind::Response => subc_client_rs::HandlerOutcome::Response(terminal.body),
        CallFrameKind::Error => {
            let error_body = serde_json::from_slice::<subc_protocol::ErrorBody>(&terminal.body)
                .unwrap_or_else(|_| subc_protocol::ErrorBody {
                    code: "fed_internal".to_string(),
                    message: "peer sent an undecodable error body".to_string(),
                });
            subc_client_rs::HandlerOutcome::Error {
                code: error_body.code,
                message: error_body.message,
            }
        }
        _ => unreachable!("only terminal call_frame kinds reach the re-export handler"),
    }
}

fn with_effect_suffix(message: &str, effect: &EffectRef) -> String {
    format!("{} [effect:{}:{}]", message, effect.incarnation, effect.seq)
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown-device".to_string())
}

fn rand_f64() -> f64 {
    use rand::Rng;
    rand::rng().random()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        frame::{parse_header, FrameAssembler},
        identity::DeviceKeypair,
        profile::{DEFAULT_AUDIT_MAX_ROWS, DEFAULT_AUDIT_RETENTION_MS},
        rdv::DecimalString,
        session::{exchange_hello, FEATURE_EFFECTS_V1},
        transport::{initiate, respond, NoiseSession, WsCarrier},
    };
    use serde_json::json;

    use crate::{
        forwarder::{DispatchOutcome, InboundCall, LocalDispatch, OutboundCallFrame},
        store::{AuditChainState, AuditEvent, LedgerMeta},
        subc::ScriptedCatalogResult,
    };

    mod exposure_conformance {
        include!("exposure_conformance.rs");
    }
    use std::{
        collections::VecDeque,
        path::{Path, PathBuf},
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };
    use tokio::{
        io::{AsyncWriteExt, DuplexStream},
        net::TcpListener,
        time::timeout,
    };
    use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

    const INC_B: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";

    fn local_catalog(generation: u64) -> LocalCatalog {
        LocalCatalog {
            generation,
            modules: Vec::new(),
        }
    }

    fn catalog_test_shared(
        label: &str,
        results: Vec<ScriptedCatalogResult>,
    ) -> (PathBuf, Arc<Shared>) {
        let root = temp_dir(label);
        let keypair = Arc::new(DeviceKeypair::generate().unwrap());
        let profile = Profile::parse(
            r#"{
              "device_key_path": "/tmp/fed-catalog-hub-test.key",
              "peers": []
            }"#,
            keypair.public(),
        )
        .unwrap();
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let health = Arc::new(HealthState::default());
        (
            root.clone(),
            Arc::new(Shared {
                keypair,
                profile,
                store,
                roster: RosterAuthority::new(),
                local_membership: LocalMembershipAuthority::new(),
                catalog: CatalogClient::scripted(results),
                catalog_tx: new_catalog_watch(),
                active_peers: Default::default(),
                catalog_hub_wake: Default::default(),
                dispatch: ConsumerDispatchShared::disconnected(),
                relay_control: None,
                connection_file: root.join("unused-connection.json"),
                own_module_id: "fed-catalog-hub-test".to_string(),
                health,
                shutdown: CancellationToken::new(),
                catalog_parse_permits: new_catalog_parse_permits(),
                startup_buffer_budget: new_startup_buffer_budget(),
            }),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn startup_catalog_seed_exhausts_transient_retries_without_fabricating_catalog() {
        let (root, shared) = catalog_test_shared(
            "catalog-seed-transient",
            vec![
                ScriptedCatalogResult::Transient("first".to_string()),
                ScriptedCatalogResult::Transient("second".to_string()),
                ScriptedCatalogResult::Transient("third".to_string()),
            ],
        );
        let seeded = tokio::spawn({
            let shared = Arc::clone(&shared);
            async move { seed_catalog_hub(&shared).await }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(CATALOG_SEED_RETRY_DELAY).await;
        tokio::task::yield_now().await;
        tokio::time::advance(CATALOG_SEED_RETRY_DELAY).await;

        let error = seeded.await.unwrap().unwrap_err();
        assert!(error.contains("failed after 3 attempts"), "{error}");
        assert_eq!(shared.catalog.poll_count(), CATALOG_SEED_ATTEMPTS);
        assert!(shared.catalog_tx.borrow().is_none());
        assert_eq!(shared.health.snapshot()["last_successful_poll_ms"], 0);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn incompatible_catalog_seed_fails_startup_without_retry() {
        let (root, shared) = catalog_test_shared(
            "catalog-seed-incompatible",
            vec![ScriptedCatalogResult::Incompatible(
                "wire version mismatch".to_string(),
            )],
        );

        let error = seed_catalog_hub(&shared).await.unwrap_err();
        assert!(error.contains("refusing startup"), "{error}");
        assert_eq!(shared.catalog.poll_count(), 1);
        assert!(shared.catalog_tx.borrow().is_none());
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn catalog_hub_short_join_retimes_one_poll_and_fans_out_one_generation() {
        let (root, shared) = catalog_test_shared(
            "catalog-single-flight",
            vec![
                ScriptedCatalogResult::Catalog(local_catalog(1)),
                ScriptedCatalogResult::Catalog(local_catalog(2)),
            ],
        );
        seed_catalog_hub(&shared).await.unwrap();
        let mut first_rx = shared.catalog_tx.subscribe();
        let mut second_rx = shared.catalog_tx.subscribe();
        assert!(matches!(
            &*first_rx.borrow_and_update(),
            Some(Ok(catalog)) if catalog.generation == 1
        ));
        assert!(matches!(
            &*second_rx.borrow_and_update(),
            Some(Ok(catalog)) if catalog.generation == 1
        ));

        let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
        tokio::task::yield_now().await;
        let mut long_peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        long_peer.keepalive_interval_ms = 10_000;
        shared.register_active_peer(&long_peer);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(shared.catalog.poll_count(), 1);

        let mut short_peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        short_peer.keepalive_interval_ms = 1_000;
        shared.register_active_peer(&short_peer);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(999)).await;
        assert_eq!(shared.catalog.poll_count(), 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        first_rx.changed().await.unwrap();
        second_rx.changed().await.unwrap();

        assert_eq!(
            shared.catalog.poll_count(),
            2,
            "one hub tick must issue one RPC"
        );
        assert!(matches!(
            &*first_rx.borrow_and_update(),
            Some(Ok(catalog)) if catalog.generation == 2
        ));
        assert!(matches!(
            &*second_rx.borrow_and_update(),
            Some(Ok(catalog)) if catalog.generation == 2
        ));
        assert_eq!(
            shared
                .active_peers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            2
        );

        shared.shutdown.cancel();
        hub.await.unwrap();
        drop(first_rx);
        drop(second_rx);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn unchanged_success_refreshes_health_and_transient_poll_retains_catalog() {
        let (root, shared) = catalog_test_shared(
            "catalog-health-retain",
            vec![
                ScriptedCatalogResult::Catalog(local_catalog(4)),
                ScriptedCatalogResult::Catalog(local_catalog(4)),
                ScriptedCatalogResult::Transient("temporary control failure".to_string()),
            ],
        );
        seed_catalog_hub(&shared).await.unwrap();
        shared.health.set_last_successful_poll_ms(1);
        let mut rx = shared.catalog_tx.subscribe();
        let _ = rx.borrow_and_update();
        let mut peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        peer.keepalive_interval_ms = 1_000;
        shared.register_active_peer(&peer);
        let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(shared.catalog.poll_count(), 2);
        assert!(
            shared.health.snapshot()["last_successful_poll_ms"]
                .as_u64()
                .unwrap()
                > 1,
            "an unchanged generation is still a successful health poll"
        );
        assert!(
            !rx.has_changed().unwrap(),
            "unchanged generation must not wake peers"
        );

        let health_after_success = shared.health.snapshot()["last_successful_poll_ms"]
            .as_u64()
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(shared.catalog.poll_count(), 3);
        assert_eq!(
            shared.health.snapshot()["last_successful_poll_ms"],
            health_after_success
        );
        assert!(matches!(
            &*shared.catalog_tx.borrow(),
            Some(Ok(catalog)) if catalog.generation == 4
        ));
        assert!(
            !rx.has_changed().unwrap(),
            "transient error must retain the watch value"
        );

        shared.shutdown.cancel();
        hub.await.unwrap();
        drop(rx);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn seeded_catalog_is_force_sent_and_failed_entry_send_retries_on_prune_tick() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local_catalog(7)))));
        session.snapshot_send_failures.store(1, Ordering::Relaxed);
        let attempts = Arc::clone(&session.snapshot_send_attempts);
        let shutdown = session.shared.shutdown.clone();
        let task = tokio::spawn(session.run(events));

        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        assert!(matches!(frame.header, FedHeader::Catalog { .. }));
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            2,
            "entry send failure must leave the generation stale for prune retry"
        );

        shutdown.cancel();
        let reason = task.await.unwrap();
        assert!(matches!(reason, CloseReason::LocalBye { ref code } if code == SHUTDOWN_BYE));
        harness.cleanup();
    }

    #[tokio::test]
    async fn hub_terminal_reaches_peer_wire_before_process_shutdown() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session_with_catalog(
            None,
            None,
            CatalogClient::scripted(vec![
                ScriptedCatalogResult::Catalog(local_catalog(1)),
                ScriptedCatalogResult::Incompatible("wire version mismatch".to_string()),
            ]),
        );
        seed_catalog_hub(&session.shared).await.unwrap();
        session
            .shared
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session.peer.public_key.fingerprint(), 1);
        let shared = Arc::clone(&session.shared);
        let task = tokio::spawn(session.run(events));
        assert!(matches!(
            harness.next_peer_frame(Duration::from_secs(1)).await.header,
            FedHeader::Catalog { .. }
        ));

        let (published_tx, published_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let hub = tokio::spawn(run_catalog_hub_loop(
            Arc::clone(&shared),
            Some(BeforeIncompatibleCancel {
                published: published_tx,
                release: release_rx,
            }),
        ));
        timeout(Duration::from_secs(1), published_rx)
            .await
            .expect("hub did not publish terminal")
            .unwrap();
        assert!(
            !shared.shutdown.is_cancelled(),
            "terminal publication must precede process cancellation"
        );
        let bye = harness.next_peer_frame(Duration::from_secs(1)).await;
        assert!(matches!(
            bye.header,
            FedHeader::Bye { ref code, .. } if code == INCOMPATIBLE_DAEMON_BYE
        ));

        release_tx.send(()).unwrap();
        hub.await.unwrap();
        assert!(shared.shutdown.is_cancelled());
        let reason = task.await.unwrap();
        assert!(matches!(
            reason,
            CloseReason::LocalBye { ref code } if code == INCOMPATIBLE_DAEMON_BYE
        ));
        harness.cleanup();
    }

    fn registry_test_manager(shared: Arc<Shared>) -> ConnectionManager {
        let peer = Arc::new(peer_for_tombstone_test(
            DeviceKeypair::generate().unwrap().public(),
        ));
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        ConnectionManager::new(PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission: PeerAdmission::new(),
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        })
    }

    fn active_registry_len(shared: &Shared) -> usize {
        shared
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    async fn finish_test_active(
        active: ActivePeerSession,
        peer: tokio::task::JoinHandle<CloseReason>,
        code: &str,
    ) {
        let _ = active.handle.bye(code).await;
        let _ = active.task.await.unwrap();
        let _ = peer.await.unwrap();
    }

    #[tokio::test]
    async fn active_registry_tracks_ordinary_dormant_tombstone_replacement_and_shutdown_teardown() {
        let (root, shared) = catalog_test_shared("active-registry-audit", Vec::new());
        let mut manager = registry_test_manager(Arc::clone(&shared));
        let mut active = None;

        let (ordinary, ordinary_peer) = active_tcp_session(1_000).await;
        manager.install_active_session(&mut active, ordinary);
        assert_eq!(active_registry_len(&shared), 1);
        let ordinary = manager.take_active_session(&mut active).unwrap();
        assert_eq!(active_registry_len(&shared), 0);
        finish_test_active(ordinary, ordinary_peer, "ordinary_close").await;

        let (mut dormant, dormant_peer) = active_tcp_session(1_000).await;
        dormant.carrier = CarrierKind::RelayWs;
        manager.install_active_session(&mut active, dormant);
        assert_eq!(active_registry_len(&shared), 1);
        let dormant = manager.take_active_session(&mut active).unwrap();
        let dormant_state = manager.enter_dormant(dormant.negotiated.clone());
        assert_eq!(active_registry_len(&shared), 0);
        finish_test_active(dormant, dormant_peer, "dormant_transition").await;
        manager
            .close_active_for_snapshot_withdrawal(&mut active, &mut Some(dormant_state))
            .await;
        assert_eq!(active_registry_len(&shared), 0);

        let (tombstoned, tombstoned_peer) = active_tcp_session(1_000).await;
        manager.install_active_session(&mut active, tombstoned);
        assert_eq!(active_registry_len(&shared), 1);
        manager
            .close_active_for_tombstone(&mut active, &mut None)
            .await;
        assert_eq!(active_registry_len(&shared), 0);
        let _ = tombstoned_peer.await.unwrap();

        let (replaced, replaced_peer) = active_tcp_session(1_000).await;
        manager.install_active_session(&mut active, replaced);
        let replaced = manager.take_active_session(&mut active).unwrap();
        finish_test_active(replaced, replaced_peer, DUPLICATE_SESSION_BYE).await;
        let (replacement, replacement_peer) = active_tcp_session(1_000).await;
        manager.install_active_session(&mut active, replacement);
        assert_eq!(
            active_registry_len(&shared),
            1,
            "replacement must leave exactly its survivor registered"
        );
        let replacement = manager.take_active_session(&mut active).unwrap();
        finish_test_active(replacement, replacement_peer, "replacement_close").await;
        assert_eq!(active_registry_len(&shared), 0);

        let (shutdown_active, shutdown_peer) = active_tcp_session(1_000).await;
        manager.install_active_session(&mut active, shutdown_active);
        assert_eq!(active_registry_len(&shared), 1);
        manager.close_active_for_shutdown(active, None).await;
        assert_eq!(active_registry_len(&shared), 0);
        let _ = shutdown_peer.await.unwrap();

        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn mutation_guard_state_is_authority_owned_across_external_close() {
        fn effect(seq: u64) -> EffectRef {
            EffectRef {
                incarnation: INC_B.to_string(),
                seq,
            }
        }

        let pre_intent = PeerAdmission::new();
        {
            let _guard = pre_intent.mint_guard(0);
            // A proven pre-intent exit has no effect identity and must be vacuous.
        }
        assert!(pre_intent.obligations_clear());
        assert!(pre_intent.recovery_effects().is_empty());

        let externally_closed_pre_intent = PeerAdmission::new();
        let guard = externally_closed_pre_intent.mint_guard(0);
        externally_closed_pre_intent.close("test pre-intent close");
        drop(guard);
        assert!(
            externally_closed_pre_intent.obligations_clear(),
            "a handed-off guard with no possible effect identity is vacuous"
        );

        let maybe_committed = PeerAdmission::new();
        {
            let mut guard = maybe_committed.mint_guard(0);
            guard.set_effect(effect(1));
            // Once intent I/O may have started, Drop must create a probeable obligation.
        }
        assert_eq!(maybe_committed.recovery_effects(), vec![effect(1)]);
        assert!(!maybe_committed.obligations_clear());
        maybe_committed.resolve_recovery(&effect(1));
        assert!(maybe_committed.obligations_clear());

        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let generation = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let mut guard = harness.admission.mint_guard(generation);
        guard.set_effect(effect(2));
        assert!(guard.commit_succeeded());

        // External close must transition the same authority entry that a late terminal disarms.
        harness.admission.close("test external close");
        assert_eq!(harness.admission.recovery_effects(), vec![effect(2)]);
        assert!(
            !harness.admission.obligations_clear(),
            "Complete must remain impossible until the handed-off guard is disarmed"
        );
        guard.disarm();
        assert!(harness.admission.obligations_clear());
        assert!(harness.admission.recovery_effects().is_empty());
        drop(guard);
        harness.cleanup();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_mint_session_swap_refuses_stale_generation_without_wire() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(0);
        first
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeTransmitTokenMint, move || {
                let _ = entered_tx.send(());
                resume_rx.recv().expect("test activation resume dropped");
            });
        let handler = first.handler(true, 1_000);
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        entered_rx.await.unwrap();

        let (replacement_generation, _, _) = first
            .admission
            .bind_session(second.handle.clone(), &second.negotiated, false)
            .expect("replacement session binds through admission activation");
        let replacement_budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(first.admission.final_install(
            replacement_generation,
            &first.link_handle,
            &replacement_budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));
        resume_tx.send(()).unwrap();

        assert!(first.no_peer_frame_for(Duration::from_millis(100)).await);
        assert!(
            second.no_peer_frame_for(Duration::from_millis(100)).await,
            "a stale guard must never transmit through the replacement session"
        );
        assert!(matches!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Error { ref code, ref message }
                if code == "fed_partition" && message.contains("session changed before transmission")
        ));
        let rows = first
            .store
            .send_log_unsettled_for_peer(&first.peer_fp)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "intent");
        assert_eq!(first.admission.recovery_effects().len(), 1);
        first.cleanup();
        second.cleanup();
    }

    #[tokio::test]
    async fn minted_token_stays_bound_to_the_fenced_original_session() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: first.store.incarnation().to_string(),
            seq: first.store.next_seq().unwrap(),
        };
        let generation = first
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let mut guard = first.admission.mint_guard(generation);
        guard.set_effect(effect.clone());
        first
            .store
            .send_log_intent(
                &first.peer_fp,
                "peer-incarnation",
                "peer-ledger-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        assert!(guard.commit_succeeded());
        let token = guard.transmit_token().unwrap();

        let (replacement_generation, _, _) = first
            .admission
            .bind_session(second.handle.clone(), &second.negotiated, false)
            .expect("replacement session binds through admission activation");
        let replacement_budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(first.admission.final_install(
            replacement_generation,
            &first.link_handle,
            &replacement_budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));

        assert!(
            token
                .send(outbound_catalog(2), Duration::from_secs(1))
                .await
                .is_err(),
            "the token must fail closed on its fenced original session"
        );
        assert!(first.no_peer_frame_for(Duration::from_millis(100)).await);
        assert!(
            second.no_peer_frame_for(Duration::from_millis(100)).await,
            "an already-minted token must not route through the replacement"
        );
        assert_eq!(
            first.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        guard.handoff("fenced exact session requires recovery");
        assert_eq!(first.admission.recovery_effects(), vec![effect]);
        first.cleanup();
        second.cleanup();
    }

    #[tokio::test]
    async fn mutating_cancel_stays_on_the_transmitted_session_after_slot_swap() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = first.spawn_origin_pump();
        let handler = first.handler(true, 30_000);
        let cancellation = CancellationToken::new();
        let task = tokio::spawn({
            let cancellation = cancellation.clone();
            async move {
                handler
                    .handle_request(cancellation, call_body("mutate"))
                    .await
            }
        });
        let call = first.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, _, _) = take_call(call);
        first.link_handle.install(second.handle.clone());
        cancellation.cancel();

        // Real await_outcome cancellation must follow the CALL's exact session, not the slot.
        let cancel = first.next_peer_frame(Duration::from_secs(1)).await;
        assert!(matches!(
            cancel.header,
            FedHeader::CallCancel { effect: ref received } if received == &effect
        ));
        assert!(second.no_peer_frame_for(Duration::from_millis(100)).await);
        first
            .send_terminal(
                &effect,
                "error",
                serde_json::to_vec(&subc_protocol::ErrorBody {
                    code: "fed_cancelled".to_string(),
                    message: "serving side acknowledged cancellation".to_string(),
                })
                .unwrap(),
            )
            .await;
        assert!(matches!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_cancelled"
        ));
        first.cleanup();
        second.cleanup();
    }

    #[tokio::test]
    async fn tombstone_revokes_existing_and_future_inbound_permits() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (generation, authority_generation) = {
            let state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            (state.session_generation, state.authority_generation)
        };
        let permit = harness
            .admission
            .inbound_permit(generation, authority_generation)
            .expect("active session admits inbound calls");

        // Publication between permit mint and dispatch must win the authority linearization.
        harness.admission.publish_tombstone();
        let dispatch_count = StdMutex::new(0usize);
        if let Some(_dispatch) = permit.admit_dispatch() {
            *dispatch_count.lock().unwrap() += 1;
        }
        assert_eq!(*dispatch_count.lock().unwrap(), 0);
        assert!(harness
            .admission
            .inbound_permit(generation, authority_generation)
            .is_none());
        harness.cleanup();
    }

    #[tokio::test]
    async fn local_hard_fence_closes_real_session_without_remote_tombstone() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (generation, authority_generation) = {
            let state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            (state.session_generation, state.authority_generation)
        };
        let permit = harness
            .admission
            .inbound_permit(generation, authority_generation)
            .expect("active session admits inbound calls");
        let entry = RosterEntry::local(LocalTrust::Revoked, 2);
        assert!(harness
            .admission
            .local_membership
            .latch_downgrade(entry, true)
            .is_some());
        harness.admission.publish_local_membership_downgrade(true);
        assert!(harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session
            .as_ref()
            .is_some_and(|session| session.fence.is_cancelled()));
        assert!(!harness.admission.is_tombstoned());
        assert!(permit.admit_dispatch().is_none());
        assert!(harness
            .admission
            .inbound_permit(generation, authority_generation)
            .is_none());
        harness.cleanup();
    }

    #[test]
    fn serving_replay_header_marks_an_omitted_body() {
        let header = call_frame_header(INC_B, 7, "response", false, true, true);
        let value: serde_json::Value = serde_json::from_slice(&header).unwrap();

        assert_eq!(value["body_omitted"], true);
        assert_eq!(value["effect"]["seq"], 7);
        assert_eq!(value["k"], "response");
    }

    #[derive(Debug, Clone, Copy)]
    enum ArbitrationCarrier {
        Tcp,
        Ws,
    }

    struct ActivationPeer {
        stream: DuplexStream,
        noise: NoiseSession,
        assembler: FrameAssembler,
        pending: VecDeque<FedFrame>,
    }

    impl ActivationPeer {
        async fn next_frame(&mut self, within: Duration) -> FedFrame {
            if let Some(frame) = self.pending.pop_front() {
                return frame;
            }
            let deadline = tokio::time::Instant::now() + within;
            loop {
                let mut plaintext = Vec::new();
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                timeout(
                    remaining,
                    self.noise.recv_chunk(&mut self.stream, &mut plaintext),
                )
                .await
                .expect("activation peer frame timed out")
                .unwrap();
                self.pending
                    .extend(self.assembler.feed(&plaintext).unwrap());
                if let Some(frame) = self.pending.pop_front() {
                    return frame;
                }
            }
        }

        async fn next_effect_frame(&mut self, within: Duration) -> FedFrame {
            let deadline = tokio::time::Instant::now() + within;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = self.next_frame(remaining).await;
                if matches!(
                    &frame.header,
                    FedHeader::Call { .. } | FedHeader::EffectStatus { .. }
                ) {
                    return frame;
                }
            }
        }

        async fn no_effect_frame_for(&mut self, duration: Duration) -> bool {
            let deadline = tokio::time::Instant::now() + duration;
            loop {
                while let Some(frame) = self.pending.pop_front() {
                    if matches!(
                        &frame.header,
                        FedHeader::Call { .. } | FedHeader::EffectStatus { .. }
                    ) {
                        return false;
                    }
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return true;
                }
                let mut plaintext = Vec::new();
                match timeout(
                    remaining,
                    self.noise.recv_chunk(&mut self.stream, &mut plaintext),
                )
                .await
                {
                    Err(_) => return true,
                    Ok(Ok(_)) => self
                        .pending
                        .extend(self.assembler.feed(&plaintext).unwrap()),
                    Ok(Err(_)) => return true,
                }
            }
        }

        async fn send_terminal(&mut self, effect: &EffectRef, body: &[u8]) {
            let header = call_frame_header(
                &effect.incarnation,
                effect.seq,
                "response",
                false,
                true,
                false,
            );
            self.noise
                .send_all(&mut self.stream, &encode_frame(&header, body))
                .await
                .unwrap();
        }

        async fn send_bye(&mut self) {
            let header = serde_json::to_vec(&serde_json::json!({
                "type": "bye",
                "code": "test_done",
            }))
            .unwrap();
            self.noise
                .send_all(&mut self.stream, &encode_frame(&header, &[]))
                .await
                .unwrap();
        }
    }

    struct Harness {
        root: PathBuf,
        store: Arc<FedStore>,
        handle: SessionHandle,
        link_handle: PeerLinkHandle,
        admission: Arc<PeerAdmission>,
        health: Arc<HealthState>,
        events: Option<mpsc::Receiver<SessionEvent>>,
        outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
        lane: Arc<Mutex<()>>,
        peer_fp: String,
        peer_public: PublicKey,
        negotiated: NegotiatedSession,
        peer_stream: DuplexStream,
        peer_noise: NoiseSession,
        peer_assembler: FrameAssembler,
        peer_pending: VecDeque<FedFrame>,
        driver_task: tokio::task::JoinHandle<()>,
    }

    impl Harness {
        async fn new(peer_features: &[&str]) -> Self {
            let root = temp_dir("runtime");
            let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
            let alice = DeviceKeypair::generate().unwrap();
            let bob = DeviceKeypair::generate().unwrap();
            let peer_fp = bob.public().fingerprint();
            let (mut origin_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
            let bob_pub = bob.public();
            let pinned = [alice.public()];
            let (origin_noise, peer_noise) = tokio::join!(
                initiate(&mut origin_stream, &alice, bob_pub),
                respond(&mut peer_stream, &bob, &pinned),
            );
            let (mut origin_noise, mut peer_noise) = (origin_noise.unwrap(), peer_noise.unwrap());

            let origin_params = params("origin", store.incarnation(), &[FEATURE_EFFECTS_V1], 1000);
            let peer_params = params("peer", INC_B, peer_features, 60_000);
            let (origin_negotiated, peer_negotiated) = tokio::join!(
                exchange_hello(&mut origin_stream, &mut origin_noise, &origin_params),
                exchange_hello(&mut peer_stream, &mut peer_noise, &peer_params),
            );
            let origin_negotiated = origin_negotiated.unwrap();
            let (driver, handle, events) = SessionDriver::new(
                origin_stream,
                origin_noise,
                origin_negotiated.clone(),
                origin_params,
            );
            let driver_task = tokio::spawn(driver.run());
            let link_handle = PeerLinkHandle::with_session(handle.clone());
            let health = Arc::new(HealthState::default());
            health.set_established("peer", CarrierKind::Tcp);
            let admission = PeerAdmission::new_for_peer(
                Arc::clone(&health),
                "peer".to_string(),
                DEFAULT_MAX_BODY_BYTES,
            );
            admission.reconstruct_origin_send_log_capacity(&store, &peer_fp);
            let (generation, _, _) = admission
                .bind_session(handle.clone(), &origin_negotiated, false)
                .expect("test peer is not tombstoned");
            let execution_budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
            assert!(admission.final_install(
                generation,
                &link_handle,
                &execution_budget,
                DEFAULT_MAX_IN_FLIGHT as usize,
            ));
            let peer_negotiated = peer_negotiated.unwrap();

            Self {
                root,
                store,
                handle,
                link_handle,
                admission,
                health,
                events: Some(events),
                outbound: Arc::new(Mutex::new(HashMap::new())),
                lane: Arc::new(Mutex::new(())),
                peer_fp,
                peer_public: bob_pub,
                negotiated: origin_negotiated,
                peer_stream,
                peer_noise,
                peer_assembler: FrameAssembler::new(peer_negotiated.peer_max_body_bytes as usize),
                peer_pending: VecDeque::new(),
                driver_task,
            }
        }

        fn peer_session(
            &mut self,
            startup_barrier: Option<StartupBarrier>,
            startup_buffered: Option<Arc<Notify>>,
        ) -> (
            PeerSession,
            mpsc::Receiver<SessionEvent>,
            Arc<ConsumerDispatchShared>,
            Arc<PeerLink>,
        ) {
            let catalog = CatalogClient::new(&self.root.join("missing-connection.json"));
            self.peer_session_with_catalog(startup_barrier, startup_buffered, catalog)
        }

        fn peer_session_with_catalog(
            &mut self,
            startup_barrier: Option<StartupBarrier>,
            startup_buffered: Option<Arc<Notify>>,
            catalog: CatalogClient,
        ) -> (
            PeerSession,
            mpsc::Receiver<SessionEvent>,
            Arc<ConsumerDispatchShared>,
            Arc<PeerLink>,
        ) {
            let own_keypair = Arc::new(DeviceKeypair::generate().unwrap());
            let raw_profile = format!(
                r#"{{
                  "device_key_path": "/tmp/fed-test.key",
                  "listen_addr": "127.0.0.1:7841",
                  "peers": [{{
                    "name": "peer",
                    "public_key_hex": "{}",
                    "expose": [{{"module":"remote","tool":"mutate"}}],
                    "bind_identity": {{
                      "project_root": ".",
                      "harness": "fed-test",
                      "session": "peer-session"
                    }}
                  }}]
                }}"#,
                self.peer_public.to_hex()
            );
            let profile = Profile::parse(&raw_profile, own_keypair.public()).unwrap();
            let peer = Arc::new(
                Profile::parse(&raw_profile, own_keypair.public())
                    .unwrap()
                    .peers
                    .into_iter()
                    .next()
                    .unwrap(),
            );
            let dispatch = ConsumerDispatchShared::disconnected();
            let shared = Arc::new(Shared {
                keypair: own_keypair,
                profile,
                store: Arc::clone(&self.store),
                roster: RosterAuthority::new(),
                local_membership: LocalMembershipAuthority::new(),
                catalog,
                catalog_tx: new_catalog_watch(),
                active_peers: Default::default(),
                catalog_hub_wake: Default::default(),
                dispatch: Arc::clone(&dispatch),
                relay_control: None,
                connection_file: self.root.join("missing-connection.json"),
                own_module_id: "fed-test".to_string(),
                health: Arc::clone(&self.health),
                shutdown: CancellationToken::new(),
                catalog_parse_permits: new_catalog_parse_permits(),
                startup_buffer_budget: new_startup_buffer_budget(),
            });
            let (_accepted_tx, accepted_rx) = mpsc::channel(1);
            let (_control_tx, control_rx) = mpsc::channel(1);
            let runtime = PeerRuntime {
                shared,
                peer,
                origin: PeerOrigin::StaticProfile,
                admission: Arc::clone(&self.admission),
                mutating_lane: Arc::clone(&self.lane),
                accepted_rx,
                control_rx,
            };
            let link = Arc::new(PeerLink::new(&runtime));
            let (generation, fence) = {
                let state = self
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned");
                let session = state.session.as_ref().expect("test session is bound");
                (session.generation, session.fence.clone())
            };
            link.session.install(self.handle.clone());
            let session = PeerSession {
                shared: Arc::clone(&runtime.shared),
                peer: Arc::clone(&runtime.peer),
                negotiated: self.negotiated.clone(),
                handle: self.handle.clone(),
                link,
                startup_barrier,
                admission_generation: generation,
                authority_generation: self.admission.authority_snapshot().authority_generation,
                local_membership_generation: self
                    .admission
                    .authority_snapshot()
                    .local_membership_generation,
                session_fence: fence,
                tombstone_token: self.admission.tombstone_token(),
                membership_token: self.admission.membership_token(),
                effect_status_limiter: Arc::new(Mutex::new(EffectStatusLimiter::new())),
                startup_buffer_policy: StartupBufferPolicy::default(),
                test_effect_status_lookup_panics: Arc::new(AtomicBool::new(false)),
                startup_buffered,
                snapshot_send_failures: Arc::new(AtomicU64::new(0)),
                snapshot_send_attempts: Arc::new(AtomicU64::new(0)),
            };
            let events = self
                .events
                .take()
                .expect("peer session events already taken");
            let retained_link = Arc::clone(&session.link);
            (session, events, dispatch, retained_link)
        }

        fn handler(&self, _peer_effects_v1: bool, deadline_ms: u64) -> Arc<ReexportHandler> {
            let tool_modes = HashMap::from([
                ("pure".to_string(), WireExecutionMode::Pure),
                ("mutate".to_string(), WireExecutionMode::Mutating),
                ("unfenceable".to_string(), WireExecutionMode::Unfenceable),
            ]);
            Arc::new(ReexportHandler {
                session: self.link_handle.clone(),
                admission: Arc::clone(&self.admission),
                health: Arc::clone(&self.health),
                peer_name: "peer".to_string(),
                outbound: Arc::clone(&self.outbound),
                store: Arc::clone(&self.store),
                peer_fp: self.peer_fp.clone(),
                remote_module: "remote".to_string(),
                route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
                tool_modes,
                ops_modes: HashMap::new(),
                mutating_lane: Arc::clone(&self.lane),
                deadline_ms,
                provider_generation: 0,
                metadata_parse_count: AtomicU64::new(0),
            })
        }

        fn provider_handler(&self, deadline_ms: u64) -> Arc<ReexportHandler> {
            let generation = self.admission.register_provider();
            assert!(self.admission.activate_provider(generation));
            let mut handler = self.handler(true, deadline_ms);
            Arc::get_mut(&mut handler)
                .expect("new handler has one owner")
                .provider_generation = generation;
            handler
        }

        fn management_handler(
            &self,
            _peer_effects_v1: bool,
            deadline_ms: u64,
        ) -> Arc<ReexportHandler> {
            Arc::new(ReexportHandler {
                session: self.link_handle.clone(),
                admission: Arc::clone(&self.admission),
                health: Arc::clone(&self.health),
                peer_name: "peer".to_string(),
                outbound: Arc::clone(&self.outbound),
                store: Arc::clone(&self.store),
                peer_fp: self.peer_fp.clone(),
                remote_module: "remote".to_string(),
                route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
                tool_modes: HashMap::new(),
                ops_modes: HashMap::from([
                    ("usage.get".to_string(), WireOpKind::Query),
                    ("usage.reset".to_string(), WireOpKind::Mutate),
                ]),
                mutating_lane: Arc::clone(&self.lane),
                deadline_ms,
                provider_generation: 0,
                metadata_parse_count: AtomicU64::new(0),
            })
        }

        fn spawn_origin_pump(&mut self) -> tokio::task::JoinHandle<()> {
            let mut events = self.events.take().expect("origin pump already spawned");
            let outbound = Arc::clone(&self.outbound);
            tokio::spawn(async move {
                while let Some(event) = events.recv().await {
                    match event {
                        SessionEvent::Frame(frame) => {
                            if let FedHeader::CallFrame {
                                effect,
                                kind,
                                body_omitted,
                                ..
                            } = frame.header
                            {
                                if !kind.is_terminal() {
                                    continue;
                                }
                                let entry = outbound.lock().await.remove(&effect);
                                if let Some(entry) = entry {
                                    let _ = entry.reply.send(OutboundReply::Terminal(
                                        OutboundTerminal {
                                            kind,
                                            body: frame.body,
                                            body_omitted,
                                        },
                                    ));
                                }
                            }
                        }
                        SessionEvent::Watermark(_) => {}
                        SessionEvent::Closed(_) => {
                            let mut pending = outbound.lock().await;
                            let effects = std::mem::take(&mut *pending);
                            for (effect_ref, effect) in effects {
                                if effect.mutating {
                                    pending.insert(effect_ref, effect);
                                } else {
                                    let _ = effect.reply.send(OutboundReply::LocalError(
                                        subc_protocol::ErrorBody {
                                            code: "fed_partition".to_string(),
                                            message: "session to origin peer lost before terminal"
                                                .to_string(),
                                        },
                                    ));
                                }
                            }
                            break;
                        }
                    }
                }
            })
        }

        async fn next_peer_frame(&mut self, within: Duration) -> FedFrame {
            if let Some(frame) = self.peer_pending.pop_front() {
                return frame;
            }
            let deadline = tokio::time::Instant::now() + within;
            loop {
                let mut plaintext = Vec::new();
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                timeout(
                    remaining,
                    self.peer_noise
                        .recv_chunk(&mut self.peer_stream, &mut plaintext),
                )
                .await
                .expect("peer frame timed out")
                .unwrap();
                let frames = self.peer_assembler.feed(&plaintext).unwrap();
                self.peer_pending.extend(frames);
                if let Some(frame) = self.peer_pending.pop_front() {
                    return frame;
                }
            }
        }

        /// Wait for the keepalive that publishes one specific settled watermark.
        ///
        /// A bodyless keepalive may already be buffered from before the terminal
        /// was durably settled. It cannot carry the new watermark, so consume it
        /// and wait for the following publication instead of depending on task
        /// scheduling to make the first queued keepalive the right one.
        async fn wait_for_peer_watermark(&mut self, expected: &EffectRef, within: Duration) {
            let deadline = tokio::time::Instant::now() + within;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let frame = self.next_peer_frame(remaining).await;
                match frame.header {
                    FedHeader::Keepalive {
                        confirmed_watermark: Some(watermark),
                    } if watermark == *expected => return,
                    FedHeader::Keepalive {
                        confirmed_watermark: None,
                    } => continue,
                    other => panic!(
                        "expected keepalive publishing {}:{}, got {other:?}",
                        expected.incarnation, expected.seq
                    ),
                }
            }
        }

        /// True when no CALL-CARRYING frame arrives within `duration`.
        ///
        /// Keepalives are excluded deliberately. The origin harness negotiates a
        /// 1s keepalive interval, so a session that stays open long enough emits
        /// one on schedule, and callers asserting "nothing was transmitted" mean
        /// no effect crossed the wire -- not that the transport went silent. An
        /// earlier version compared raw frames and failed intermittently for
        /// exactly that reason: a routine keepalive landing inside the assertion
        /// window, after a slow preamble pushed the window past the interval.
        /// Diagnosed by prediction -- a 1ms interval fails every run, 60s fails
        /// none -- rather than by assuming scheduler starvation.
        async fn no_peer_frame_for(&mut self, duration: Duration) -> bool {
            if self
                .peer_pending
                .iter()
                .any(|frame| !matches!(frame.header, FedHeader::Keepalive { .. }))
            {
                return false;
            }
            let deadline = tokio::time::Instant::now() + duration;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return true;
                }
                let mut plaintext = Vec::new();
                match timeout(
                    remaining,
                    self.peer_noise
                        .recv_chunk(&mut self.peer_stream, &mut plaintext),
                )
                .await
                {
                    Err(_) => return true,
                    Ok(Ok(_)) => {
                        let frames = self.peer_assembler.feed(&plaintext).unwrap();
                        let substantive = frames
                            .iter()
                            .any(|frame| !matches!(frame.header, FedHeader::Keepalive { .. }));
                        self.peer_pending.extend(frames);
                        if substantive {
                            return false;
                        }
                        // A keepalive is not traffic for this assertion's purpose;
                        // keep waiting out the remaining window.
                    }
                    Ok(Err(_)) => return true,
                }
            }
        }

        async fn no_call_for(&mut self, duration: Duration) -> bool {
            let deadline = tokio::time::Instant::now() + duration;
            loop {
                while let Some(frame) = self.peer_pending.pop_front() {
                    if matches!(frame.header, FedHeader::Call { .. }) {
                        return false;
                    }
                }

                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return true;
                }

                let mut plaintext = Vec::new();
                match timeout(
                    remaining,
                    self.peer_noise
                        .recv_chunk(&mut self.peer_stream, &mut plaintext),
                )
                .await
                {
                    Err(_) => return true,
                    Ok(Ok(_)) => {
                        let frames = self.peer_assembler.feed(&plaintext).unwrap();
                        self.peer_pending.extend(frames);
                    }
                    Ok(Err(_)) => return true,
                }
            }
        }

        async fn send_peer_bye(&mut self, code: &str) {
            let header = serde_json::to_vec(&serde_json::json!({
                "type": "bye",
                "code": code,
            }))
            .unwrap();
            let frame = encode_frame(&header, &[]);
            self.peer_noise
                .send_all(&mut self.peer_stream, &frame)
                .await
                .unwrap();
        }

        async fn send_mutating_call(&mut self, effect: &EffectRef) {
            let header = call_header(
                &effect.incarnation,
                effect.seq,
                "remote",
                Some(&CallSurface::Tool),
                Some(true),
                None,
                30_000,
            );
            let frame = encode_frame(&header, &call_body("mutate"));
            self.peer_noise
                .send_all(&mut self.peer_stream, &frame)
                .await
                .unwrap();
        }

        async fn send_catalog(&mut self, generation: u64, body: Vec<u8>) {
            let frame = encode_frame(&catalog_header(generation), &body);
            self.peer_noise
                .send_all(&mut self.peer_stream, &frame)
                .await
                .unwrap();
        }

        async fn send_terminal(&mut self, effect: &EffectRef, kind: &str, body: Vec<u8>) {
            let header =
                call_frame_header(&effect.incarnation, effect.seq, kind, false, true, false);
            let frame = encode_frame(&header, &body);
            self.peer_noise
                .send_all(&mut self.peer_stream, &frame)
                .await
                .unwrap();
        }

        fn cleanup(self) {
            self.driver_task.abort();
            std::fs::remove_dir_all(&self.root).ok();
        }
    }

    struct CountingPureDispatch {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LocalDispatch for CountingPureDispatch {
        async fn call(
            &self,
            _module: &str,
            _surface: CallSurfaceKind,
            _body: Vec<u8>,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, AtomicOrdering::SeqCst);
            DispatchOutcome::Response(b"ok".to_vec())
        }

        async fn cancel(&self, _module: &str) {}
    }

    fn pure_inbound(effect: EffectRef) -> InboundCall {
        InboundCall {
            effect,
            module: "remote".to_string(),
            surface: CallSurface::Tool,
            mutating: None,
            confirmed_watermark: None,
            peer_mgmt_v1: false,
            authority_snapshot: AuthoritySnapshot {
                effective_verified: true,
                org_grant_exposure: None,
                exposure_indeterminate: false,
                session_generation: 1,
                authority_generation: 0,
                local_membership_generation: 0,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
            },
            deadline_ms: 5_000,
            body: br#"{"name":"mutate","arguments":{}}"#.to_vec(),
        }
    }

    fn frame_error_code(frame: &OutboundCallFrame) -> String {
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn winning_replacement_uses_peer_link_pure_authority() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, link) = harness.peer_session(None, None);
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 17,
        };
        let first = session.serving_admission(Arc::new(LedgerReachability::new(
            Arc::clone(&session.shared.store),
            link.peer_fp.clone(),
        )));
        let replacement = session.serving_admission(Arc::new(LedgerReachability::new(
            Arc::clone(&session.shared.store),
            link.peer_fp.clone(),
        )));
        let dispatch = Arc::new(CountingPureDispatch {
            calls: AtomicUsize::new(0),
        });
        let (first_out, mut first_rx) = mpsc::channel(2);
        let first_forwarder = Forwarder::new(
            Arc::clone(&dispatch),
            first,
            Arc::clone(&session.shared.store),
            link.peer_fp.clone(),
            2,
            Duration::from_secs(30),
            false,
            u64::MAX,
            first_out,
        );
        let (replacement_out, mut replacement_rx) = mpsc::channel(2);
        let replacement_forwarder = Forwarder::new(
            Arc::clone(&dispatch),
            replacement,
            Arc::clone(&session.shared.store),
            link.peer_fp.clone(),
            2,
            Duration::from_secs(30),
            false,
            u64::MAX,
            replacement_out,
        );
        let initiator = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            choose_session_winner(
                &SessionCandidate {
                    is_rekey_replacement: false,
                    connection_attempt_id_hex: Some(
                        "0000000000000000000000000000000b".to_string(),
                    ),
                    initiator_pubkey: initiator,
                },
                &SessionCandidate {
                    is_rekey_replacement: false,
                    connection_attempt_id_hex: Some(
                        "0000000000000000000000000000000a".to_string(),
                    ),
                    initiator_pubkey: initiator,
                },
            )
            .unwrap(),
            SessionWinner::Second
        );

        first_forwarder
            .on_call(&session.peer, pure_inbound(effect.clone()))
            .await;
        assert_eq!(first_rx.recv().await.unwrap().kind, "response");
        replacement_forwarder
            .on_call(&session.peer, pure_inbound(effect))
            .await;
        assert_eq!(
            frame_error_code(&replacement_rx.recv().await.unwrap()),
            "fed_duplicate_effect"
        );
        assert_eq!(dispatch.calls.load(AtomicOrdering::SeqCst), 1);
        harness.cleanup();
    }

    fn serving_path(
        harness: &mut Harness,
    ) -> (
        PeerSession,
        Arc<Forwarder<PeerDispatch>>,
        Arc<LedgerRetention>,
        mpsc::Receiver<OutboundCallFrame>,
    ) {
        let (session, _events, dispatch, _link) = harness.peer_session(None, None);
        let peer = session.peer();
        let fingerprint = peer.public_key.fingerprint();
        let bind_identity = subc_protocol::BindIdentity {
            project_root: peer.bind_identity.project_root.clone(),
            harness: peer.bind_identity.harness.clone(),
            session: peer.bind_identity.session.clone(),
        };
        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&session.shared.store),
            fingerprint.clone(),
        ));
        let retention = Arc::new(LedgerRetention::with_reachability(
            Arc::clone(&session.shared.store),
            fingerprint.clone(),
            peer.ledger_retention_grace_ms,
            Arc::clone(&reachability),
        ));
        session.shared.health.set_ledger_capacity(
            &peer.name,
            peer.max_ledger_bytes_per_peer,
            session.negotiated.peer_max_body_bytes,
            peer.max_in_flight,
        );
        let admission: Arc<dyn EffectAdmission> = Arc::new(
            LedgerAdmission::with_reachability(
                Arc::clone(&session.shared.store),
                peer.max_ledger_rows_per_peer,
                peer.max_ledger_bytes_per_peer,
                reachability,
                Arc::clone(&session.link.pure_dedup),
            )
            .with_quota_observer(session.shared.health.ledger_quota_observer(&peer.name)),
        );
        let (out, incoming) = mpsc::channel(8);
        let forwarder = Arc::new(Forwarder::with_execution_budget(
            Arc::new(PeerDispatch::new(dispatch, bind_identity)),
            admission,
            Arc::clone(&session.shared.store),
            fingerprint,
            Arc::clone(&session.link.execution_budget),
            Duration::from_millis(peer.ledger_dispatch_max_ms),
            session.negotiated.peer_supports_effects(),
            session.negotiated.peer_max_body_bytes,
            out,
        ));
        (session, forwarder, retention, incoming)
    }

    fn inbound_call_frame(
        effect: EffectRef,
        module: &str,
        mutating: bool,
        confirmed_watermark: EffectRef,
    ) -> FedFrame {
        FedFrame {
            header: FedHeader::Call {
                effect,
                module: module.to_string(),
                surface: CallSurface::Tool,
                mutating: Some(mutating),
                confirmed_watermark: Some(confirmed_watermark),
                deadline_ms: 30_000,
            },
            body: call_body("mutate"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admitted_call_folds_accrual_and_watermark_in_one_durable_transaction() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 11,
        };
        let watermark = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 7,
        };
        harness
            .store
            .ledger_meta_set(
                &harness.peer_fp,
                INC_B,
                &LedgerMeta {
                    expired_floor_seq: Some(2),
                    reachable_time_ms: 4,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        let commits_before = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, _incoming) = serving_path(&mut harness);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(0);
        harness.store.fault_hooks().arm_callback(
            FaultPoint::AfterAdmittedFsyncBeforeDispatch,
            move || {
                let _ = entered_tx.send(());
                resume_rx.recv().expect("admission resume dropped");
            },
        );
        let frame = inbound_call_frame(effect, "remote", true, watermark);
        let forwarder_for_call = Arc::clone(&forwarder);
        let retention_for_call = Arc::clone(&retention);
        let call_task = tokio::spawn(async move {
            session
                .on_frame(frame, &forwarder_for_call, &retention_for_call)
                .await;
        });
        entered_rx.await.unwrap();

        let admission_commits = harness.store.durable_transaction_commit_count() - commits_before;
        let meta = harness
            .store
            .ledger_meta_get(&harness.peer_fp, INC_B)
            .unwrap()
            .unwrap();
        resume_tx.send(()).unwrap();
        call_task.await.unwrap();

        assert_eq!(
            admission_commits, 1,
            "admitted row, reachability accrual, and watermark must use one commit"
        );
        assert_eq!(meta.high_water_seq, Some(11));
        assert_eq!(meta.expired_floor_seq, Some(2));
        assert_eq!(meta.confirmed_watermark_seq, Some(7));
        assert!(
            meta.reachable_time_ms >= 4,
            "the folded watermark must not clobber accrued reachable time"
        );
        forwarder.shutdown();
        drop(retention);
        drop(forwarder);
        harness.cleanup();
    }

    #[tokio::test]
    async fn keepalive_watermark_still_advances_without_a_call() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let watermark = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 3,
        };
        let commits_before = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, _incoming) = serving_path(&mut harness);

        assert!(session
            .handle_session_event(
                Some(SessionEvent::Watermark(watermark)),
                &forwarder,
                &retention,
            )
            .await
            .is_none());
        assert_eq!(
            harness.store.durable_transaction_commit_count() - commits_before,
            1
        );
        assert_eq!(
            harness
                .store
                .ledger_meta_get(&harness.peer_fp, INC_B)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(3)
        );

        forwarder.shutdown();
        harness.cleanup();
    }

    #[tokio::test]
    async fn pure_call_watermark_keeps_the_standalone_durable_path() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 8,
        };
        let commits_before = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, _incoming) = serving_path(&mut harness);

        session
            .on_frame(
                inbound_call_frame(
                    effect.clone(),
                    "remote",
                    false,
                    EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: 4,
                    },
                ),
                &forwarder,
                &retention,
            )
            .await;
        assert_eq!(
            harness.store.durable_transaction_commit_count() - commits_before,
            1
        );
        assert_eq!(
            harness
                .store
                .ledger_meta_get(&harness.peer_fp, INC_B)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(4)
        );
        assert_eq!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &effect)
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );

        forwarder.shutdown();
        harness.cleanup();
    }

    #[tokio::test]
    async fn refused_mutating_call_persists_its_watermark_via_fallback() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 9,
        };
        let commits_before = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);

        session
            .on_frame(
                inbound_call_frame(
                    effect.clone(),
                    "not-exposed",
                    true,
                    EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: 5,
                    },
                ),
                &forwarder,
                &retention,
            )
            .await;
        assert_eq!(incoming.recv().await.unwrap().kind, "error");
        assert_eq!(
            harness.store.durable_transaction_commit_count() - commits_before,
            1,
            "a refused mutation needs one standalone watermark commit"
        );
        assert_eq!(
            harness
                .store
                .ledger_meta_get(&harness.peer_fp, INC_B)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(5)
        );
        assert_eq!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &effect)
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );

        forwarder.shutdown();
        harness.cleanup();
    }

    fn params(
        name: &str,
        incarnation: &str,
        features: &[&str],
        keepalive_interval_ms: u64,
    ) -> HelloParams {
        HelloParams {
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms,
            incarnation: incarnation.to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: features
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
            connection_attempt_id: None,
        }
    }

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "subc-federation-runtime-test".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fed-runtime-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn audit_retention_event(seq: u64, ts_unix_ms: u64) -> AuditEvent {
        AuditEvent {
            ts_unix_ms,
            peer_fingerprint: "audit-retention-test-peer".to_string(),
            incarnation: "audit-retention-test-incarnation".to_string(),
            seq,
            module: "test".to_string(),
            tool: "audit_retention".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
        }
    }

    fn append_audit_retention_rows(store: &FedStore, count: usize, ts_unix_ms: u64) {
        let events = (0..count as u64)
            .map(|seq| audit_retention_event(seq, ts_unix_ms + seq))
            .collect::<Vec<_>>();
        store.append_audit_batch(&events).unwrap();
    }

    /// Wait on the REAL clock while yielding, because neither obvious wait
    /// works here.
    ///
    /// The prune runs through `spawn_blocking` into fsync-bound SQLite
    /// transactions, so it needs wall-clock milliseconds on a thread this task
    /// does not drive. A fixed count of `yield_now()` calls is a scheduler
    /// budget, not a time budget: it can be exhausted in microseconds, which
    /// passes on an idle machine and fails on a loaded runner.
    ///
    /// But `tokio::time` cannot supply the deadline either, because callers use
    /// `start_paused` for the worker's long poll interval. Under a paused clock
    /// the runtime auto-advances virtual time whenever it goes idle — and it is
    /// idle precisely while the blocking prune runs — so a `sleep` or `timeout`
    /// would expire instantly without the pruner having had any real time.
    ///
    /// So the deadline comes from `std::time::Instant`, which no test clock
    /// virtualizes, and progress comes from yielding, which does not advance
    /// the paused clock.
    async fn wait_for_audit_count(store: &FedStore, expected_max: u64) {
        const DEADLINE: Duration = Duration::from_secs(30);
        let started = std::time::Instant::now();
        loop {
            if store.audit_len().unwrap() <= expected_max {
                return;
            }
            assert!(
                started.elapsed() < DEADLINE,
                "audit retention did not reach {expected_max} rows within {DEADLINE:?}; found {}",
                store.audit_len().unwrap()
            );
            tokio::task::yield_now().await;
        }
    }

    fn spawn_test_audit_retention_worker(
        store: Arc<FedStore>,
        retention_ms: u64,
        max_rows: u64,
        shutdown: CancellationToken,
        wake: Arc<Notify>,
        poll_interval: Duration,
        max_batches_per_wake: usize,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(run_audit_retention_task(
            store,
            retention_ms,
            max_rows,
            shutdown,
            wake,
            poll_interval,
            max_batches_per_wake,
        ))
    }

    #[tokio::test]
    async fn audit_retention_worker_failure_is_fail_open_and_recovers() {
        let root = temp_dir("audit-retention-fail-open");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let wake = Arc::new(Notify::new());
        let append_wake = Arc::clone(&wake);
        store.register_audit_prune_wake(move || append_wake.notify_one());
        append_audit_retention_rows(&store, 1_200, 1);
        let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failed_hook = Arc::clone(&failed);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeAuditPruneCheckpointUpsert, move || {
                failed_hook.store(true, AtomicOrdering::SeqCst);
            });

        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            1_000,
            shutdown.clone(),
            wake,
            Duration::from_secs(60),
            2,
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if failed.load(AtomicOrdering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("fault hook did not fire");
        assert_eq!(store.audit_len().unwrap(), 1_200);

        // A notifier or prune failure cannot make the next committed append
        // fail; the append also provides a fresh best-effort worker wake.
        store
            .append_audit(&audit_retention_event(2_000, 2_000))
            .unwrap();
        wait_for_audit_count(&store, 750).await;
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn audit_retention_worker_converges_across_bounded_wakes() {
        let root = temp_dir("audit-retention-convergence");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let wake = Arc::new(Notify::new());
        let append_wake = Arc::clone(&wake);
        store.register_audit_prune_wake(move || append_wake.notify_one());
        append_audit_retention_rows(&store, 2_000, 1);

        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            1_000,
            shutdown.clone(),
            wake,
            Duration::from_secs(60),
            2,
        );
        wait_for_audit_count(&store, 750).await;
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn audit_retention_worker_self_reschedules_without_new_appends() {
        let root = temp_dir("audit-retention-self-reschedule");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, 5_000, 1);
        let wake = Arc::new(Notify::new());
        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            1_000,
            shutdown.clone(),
            Arc::clone(&wake),
            Duration::from_secs(60),
            1,
        );
        wake.notify_one();
        wait_for_audit_count(&store, 750).await;
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn audit_retention_worker_poll_recovers_a_lost_append_signal() {
        let root = temp_dir("audit-retention-poll-recovery");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, 1_200, 1);
        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            1_000,
            shutdown.clone(),
            Arc::new(Notify::new()),
            Duration::from_millis(5),
            2,
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
        wait_for_audit_count(&store, 750).await;
        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn audit_retention_worker_age_backlog_stays_bounded_and_drains() {
        let root = temp_dir("audit-retention-age-backlog");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, 2_000, 1);
        let wake = Arc::new(Notify::new());
        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            3_000,
            shutdown.clone(),
            Arc::clone(&wake),
            Duration::from_secs(60),
            1,
        );
        wake.notify_one();
        wait_for_audit_count(&store, 0).await;
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );
        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    fn peer_for_tombstone_test(public_key: PublicKey) -> Peer {
        Peer {
            name: "tombstone-test-peer".to_string(),
            public_key,
            address: None,
            expose: Vec::new(),
            bind_identity: BindIdentityConfig {
                project_root: PathBuf::from("."),
                harness: "fed-test".to_string(),
                session: "tombstone-test".to_string(),
            },
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
            default_deadline_ms: DEFAULT_DEADLINE_MS,
            ledger_retention_grace_ms: DEFAULT_LEDGER_RETENTION_GRACE_MS,
            max_ledger_rows_per_peer: DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            max_ledger_bytes_per_peer: DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            ledger_dispatch_max_ms: DEFAULT_DEADLINE_MS.saturating_mul(2).min(7_200_000),
            reconnect_grace_ms: DEFAULT_RECONNECT_GRACE_MS,
        }
    }

    fn store_with_malformed_tombstone(peer: PublicKey) -> (PathBuf, Arc<FedStore>) {
        let root = temp_dir("tombstone-lookup-error");
        let store_descriptor = descriptor(&root);
        drop(FedStore::open(&store_descriptor).unwrap());
        let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
        conn.execute(
            "INSERT INTO rdv_tombstones
                (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms, record_json, created_ms)
             VALUES (?1, 'enrollment', '1', '1', 'not-json', 0)",
            rusqlite::params![peer.to_hex()],
        )
        .unwrap();
        (root, Arc::new(FedStore::open(&store_descriptor).unwrap()))
    }

    fn startup_call_event(seq: u64, body_len: usize) -> SessionEvent {
        SessionEvent::Frame(FedFrame {
            header: FedHeader::Call {
                effect: EffectRef {
                    incarnation: INC_B.to_string(),
                    seq,
                },
                module: "remote".to_string(),
                surface: CallSurface::Tool,
                mutating: Some(false),
                confirmed_watermark: None,
                deadline_ms: 30_000,
            },
            body: vec![b'x'; body_len],
        })
    }

    fn startup_event_seq(event: SessionEvent) -> u64 {
        match event {
            SessionEvent::Frame(FedFrame {
                header: FedHeader::Call { effect, .. },
                ..
            }) => effect.seq,
            other => panic!("expected buffered call, got {other:?}"),
        }
    }

    #[test]
    fn startup_watermarks_consume_the_event_count_budget() {
        let aggregate = Arc::new(StartupBufferBudget::new(1024));
        let mut queue = StartupEventQueue::with_policy(
            StartupBufferPolicy {
                event_limit: 1,
                session_byte_limit: 1024,
            },
            aggregate,
        );
        let first = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        };
        let second = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 2,
        };

        assert!(queue.try_push(SessionEvent::Watermark(first)).is_ok());
        assert_eq!(
            queue.try_push(SessionEvent::Watermark(second)),
            Err(StartupBufferOverflow::EventCount)
        );
        assert_eq!(queue.events.len(), 1);
        assert_eq!(queue.retained_body_bytes, 0);
    }

    #[test]
    fn startup_process_byte_quota_is_shared_and_released() {
        let aggregate = Arc::new(StartupBufferBudget::new(6));
        let policy = StartupBufferPolicy {
            event_limit: 8,
            session_byte_limit: 8,
        };
        let mut first = StartupEventQueue::with_policy(policy, Arc::clone(&aggregate));
        let mut second = StartupEventQueue::with_policy(policy, Arc::clone(&aggregate));

        assert!(first.try_push(startup_call_event(1, 4)).is_ok());
        assert!(second.try_push(startup_call_event(2, 2)).is_ok());
        assert_eq!(aggregate.retained_body_bytes(), 6);
        assert_eq!(
            second.try_push(startup_call_event(3, 1)),
            Err(StartupBufferOverflow::ProcessBytes)
        );
        assert_eq!(second.events.len(), 1);

        assert_eq!(startup_event_seq(first.pop_front().unwrap()), 1);
        assert_eq!(aggregate.retained_body_bytes(), 2);
        assert!(second.try_push(startup_call_event(3, 1)).is_ok());
        assert_eq!(aggregate.retained_body_bytes(), 3);
        drop(first);
        drop(second);
        assert_eq!(aggregate.retained_body_bytes(), 0);
    }

    #[tokio::test]
    async fn startup_process_quota_exhaustion_closes_the_second_session() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _driver_events, _dispatch, _link) = harness.peer_session(None, None);
        let aggregate = Arc::new(StartupBufferBudget::new(6));
        let policy = StartupBufferPolicy {
            event_limit: 8,
            session_byte_limit: 8,
        };
        let mut first_session_queue =
            StartupEventQueue::with_policy(policy, Arc::clone(&aggregate));
        assert!(first_session_queue
            .try_push(startup_call_event(1, 4))
            .is_ok());

        let mut second_session_queue =
            StartupEventQueue::with_policy(policy, Arc::clone(&aggregate));
        let pending = pending_status_queries();
        let (pending_tx, pending_rx) = oneshot::channel();
        pending.lock().await.insert(
            EffectRef {
                incarnation: INC_B.to_string(),
                seq: 99,
            },
            pending_tx,
        );
        let (event_tx, mut event_rx) = mpsc::channel(1);
        event_tx.send(startup_call_event(2, 3)).await.unwrap();
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let catalog_rx = session.shared.catalog_tx.subscribe();

        let reason = session
            .wait_for_startup_barrier(
                &mut event_rx,
                &mut second_session_queue,
                StartupBarrier {
                    done: barrier_rx,
                    pending_status: Arc::clone(&pending),
                },
                &catalog_rx,
            )
            .await;

        assert!(matches!(
            reason,
            Some(CloseReason::LocalBye { code }) if code == STARTUP_BUFFER_OVERFLOW_BYE
        ));
        assert_eq!(aggregate.retained_body_bytes(), 4);
        assert!(second_session_queue.events.is_empty());
        assert!(pending.lock().await.is_empty());
        assert!(pending_rx.await.is_err());
        assert!(barrier_tx.send(()).is_err());
        drop(first_session_queue);
        assert_eq!(aggregate.retained_body_bytes(), 0);
        harness.cleanup();
    }

    #[tokio::test]
    async fn startup_count_overflow_closes_clears_recovery_and_never_dispatches() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let pending_effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 99,
        };
        let (pending_tx, pending_rx) = oneshot::channel();
        pending.lock().await.insert(pending_effect, pending_tx);
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let buffered_signal = buffered.notified();
        let (mut session, events, dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: Arc::clone(&pending),
            }),
            Some(Arc::clone(&buffered)),
        );
        session.startup_buffer_policy = StartupBufferPolicy {
            event_limit: 1,
            session_byte_limit: 1024,
        };
        let aggregate = Arc::clone(&session.shared.startup_buffer_budget);
        let recovery_handle = session.handle.clone();
        let session_task = tokio::spawn(session.run(events));

        harness
            .send_mutating_call(&EffectRef {
                incarnation: INC_B.to_string(),
                seq: 1,
            })
            .await;
        timeout(Duration::from_secs(1), buffered_signal)
            .await
            .expect("first call must fill the one-event startup queue");
        assert!(aggregate.retained_body_bytes() > 0);
        harness
            .send_mutating_call(&EffectRef {
                incarnation: INC_B.to_string(),
                seq: 2,
            })
            .await;

        let reason = timeout(Duration::from_secs(2), session_task)
            .await
            .expect("count overflow must close the session")
            .unwrap();
        assert!(matches!(
            reason,
            CloseReason::LocalBye { code } if code == STARTUP_BUFFER_OVERFLOW_BYE
        ));
        assert!(pending.lock().await.is_empty());
        assert!(recovery_handle
            .set_watermark(EffectRef {
                incarnation: INC_B.to_string(),
                seq: 100,
            })
            .await
            .is_err());
        assert!(timeout(Duration::from_secs(1), pending_rx)
            .await
            .unwrap()
            .is_err());
        assert_eq!(dispatch.dispatched_calls(), 0);
        assert_eq!(aggregate.retained_body_bytes(), 0);
        assert!(barrier_tx.send(()).is_err());
        harness.cleanup();
    }

    #[tokio::test]
    async fn startup_byte_overflow_closes_after_exact_quota_body() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let buffered_signal = buffered.notified();
        let (mut session, events, _dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending_status_queries(),
            }),
            Some(Arc::clone(&buffered)),
        );
        session.startup_buffer_policy = StartupBufferPolicy {
            event_limit: 8,
            session_byte_limit: 64,
        };
        let aggregate = Arc::clone(&session.shared.startup_buffer_budget);
        let session_task = tokio::spawn(session.run(events));

        harness.send_catalog(1, vec![b'a'; 64]).await;
        timeout(Duration::from_secs(1), buffered_signal)
            .await
            .expect("body at the exact byte quota must remain buffered");
        assert_eq!(aggregate.retained_body_bytes(), 64);
        harness.send_catalog(2, vec![b'b'; 65]).await;

        let reason = timeout(Duration::from_secs(2), session_task)
            .await
            .expect("body above the byte quota must close the session")
            .unwrap();
        assert!(matches!(
            reason,
            CloseReason::LocalBye { code } if code == STARTUP_BUFFER_OVERFLOW_BYE
        ));
        assert_eq!(aggregate.retained_body_bytes(), 0);
        assert!(barrier_tx.send(()).is_err());
        harness.cleanup();
    }

    #[tokio::test]
    async fn startup_recovery_result_bypasses_full_queue_then_calls_replay_fifo() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _driver_events, _dispatch, _link) = harness.peer_session(None, None);
        let pending = pending_status_queries();
        let status_effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 99,
        };
        let (status_tx, status_rx) = oneshot::channel();
        pending
            .lock()
            .await
            .insert(status_effect.clone(), status_tx);
        let aggregate = Arc::new(StartupBufferBudget::new(128));
        let mut queue = StartupEventQueue::with_policy(
            StartupBufferPolicy {
                event_limit: 2,
                session_byte_limit: 128,
            },
            Arc::clone(&aggregate),
        );
        let (event_tx, mut event_rx) = mpsc::channel(3);
        event_tx.send(startup_call_event(1, 5)).await.unwrap();
        event_tx.send(startup_call_event(2, 7)).await.unwrap();
        event_tx
            .send(SessionEvent::Frame(FedFrame {
                header: FedHeader::EffectStatusResult {
                    effect: status_effect,
                    status: EffectStatusKind::NotFound,
                    k: None,
                    body_omitted: false,
                    ledger_complete: true,
                    ledger_epoch: "peer-ledger-epoch".to_string(),
                },
                body: Vec::new(),
            }))
            .await
            .unwrap();
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let barrier_opener = tokio::spawn(async move {
            let answer = status_rx
                .await
                .expect("matching recovery result must reach its pending query");
            assert!(matches!(
                answer,
                StatusQueryAnswer::NotFound {
                    ledger_complete: true,
                    ..
                }
            ));
            barrier_tx.send(()).unwrap();
        });
        // The sender must outlive the barrier wait: dropping it inside the
        // opener races the closed event channel against barrier.done in the
        // unbiased select, letting the wait observe a spurious shutdown close.
        let catalog_rx = session.shared.catalog_tx.subscribe();

        let reason = session
            .wait_for_startup_barrier(
                &mut event_rx,
                &mut queue,
                StartupBarrier {
                    done: barrier_rx,
                    pending_status: Arc::clone(&pending),
                },
                &catalog_rx,
            )
            .await;
        barrier_opener.await.unwrap();

        assert_eq!(reason, None);
        assert!(pending.lock().await.is_empty());
        assert_eq!(
            queue.events.len(),
            2,
            "status result must bypass the full queue"
        );
        assert_eq!(startup_event_seq(queue.pop_front().unwrap()), 1);
        assert_eq!(startup_event_seq(queue.pop_front().unwrap()), 2);
        assert_eq!(aggregate.retained_body_bytes(), 0);
        harness.cleanup();
    }

    #[tokio::test]
    async fn apply_tombstone_returns_durable_disposition_when_control_channel_is_full() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let buffered_signal = buffered.notified();
        let (session, events, dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending,
            }),
            Some(Arc::clone(&buffered)),
        );
        let session_task = tokio::spawn(session.run(events));
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        };
        harness.send_mutating_call(&effect).await;
        buffered_signal.await;

        let (control_tx, mut control_rx) = mpsc::channel(16);
        for _ in 0..16 {
            control_tx
                .send(PeerControl::CandidatesRefreshed)
                .await
                .unwrap();
        }
        let peers = Arc::new(StdMutex::new(HashMap::from([(
            harness.peer_public,
            RendezvousPeerEntry {
                admission: Arc::clone(&harness.admission),
                control: PeerControlHandle { tx: control_tx },
                origin: PeerOrigin::StaticProfile,
            },
        )])));
        let record = LocalTombstoneRecord {
            x25519_pubkey_hex: harness.peer_public.to_hex(),
            enrollment_id: "enrollment".to_string(),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("1").unwrap(),
        };
        let store = Arc::clone(&harness.store);
        let router = AcceptRouter::new(Arc::clone(&store));
        let shutdown = CancellationToken::new();

        let durable = timeout(
            Duration::from_secs(1),
            apply_tombstone_inner(&store, &peers, &router, &shutdown, &record),
        )
        .await
        .expect("a full control channel must not stall tombstone disposition");
        assert!(durable);
        assert!(harness.admission.is_tombstoned());
        assert!(harness
            .store
            .rdv_is_tombstoned(harness.peer_public)
            .unwrap());
        for _ in 0..16 {
            assert!(matches!(
                control_rx.try_recv(),
                Ok(PeerControl::CandidatesRefreshed)
            ));
        }
        assert!(matches!(
            control_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let _ = barrier_tx.send(());
        // A call buffered by the real startup barrier remains refused even when
        // the best-effort tombstone wake is dropped from the saturated channel.
        sleep(Duration::from_millis(100)).await;
        assert_eq!(dispatch.dispatched_calls(), 0);
        timeout(Duration::from_secs(1), session_task)
            .await
            .expect("tombstoned peer session did not close")
            .unwrap();
        harness.cleanup();
    }

    async fn run_peer_insert_tombstone_race(fail_append: bool) {
        let root = temp_dir("peer-insert-tombstone-race");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let profile = Profile::parse(
            r#"{
              "device_key_path": "/tmp/fed-test.key",
              "listen_addr": "127.0.0.1:7841",
              "peers": []
            }"#,
            local_key.public(),
        )
        .unwrap();
        let shutdown = CancellationToken::new();
        let health = Arc::new(HealthState::default());
        let shared = Arc::new(Shared {
            keypair: local_key,
            profile,
            store: Arc::clone(&store),
            roster: RosterAuthority::new(),
            local_membership: LocalMembershipAuthority::new(),
            catalog: CatalogClient::new(&root.join("missing-connection.json")),
            catalog_tx: new_catalog_watch(),
            active_peers: Default::default(),
            catalog_hub_wake: Default::default(),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: root.join("missing-connection.json"),
            own_module_id: "fed-test".to_string(),
            health,
            shutdown: shutdown.clone(),
            catalog_parse_permits: new_catalog_parse_permits(),
            startup_buffer_budget: new_startup_buffer_budget(),
        });
        let router = AcceptRouter::new(Arc::clone(&store));
        let control = RendezvousRuntime::new(shared, router.clone());
        let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let record = LocalTombstoneRecord {
            x25519_pubkey_hex: peer.public_key.to_hex(),
            enrollment_id: "insert-race".to_string(),
            generation: fed_core::rdv::DecimalString::new("3").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("3").unwrap(),
        };
        if fail_append {
            store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
        }

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        control.set_before_peer_insert_hook(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        let add = tokio::task::spawn_blocking({
            let control = control.clone();
            move || control.add_peer_runtime(peer, PeerOrigin::StaticProfile)
        });
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();
        apply_tombstone_inner(&store, &control.peers, &router, &shutdown, &record).await;
        assert_eq!(
            store
                .rdv_is_tombstoned(PublicKey::from_hex(&record.x25519_pubkey_hex).unwrap())
                .unwrap(),
            !fail_append,
            "test setup must exercise the selected append disposition"
        );
        release_tx.send(()).unwrap();

        let runtime = add.await.unwrap();
        assert!(
            runtime.admission.is_tombstoned(),
            "post-insert checks must revoke an admission created during publication"
        );
        shutdown.cancel();
        drop(runtime);
        drop(control);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_insert_rechecks_transient_tombstone_after_failed_append() {
        run_peer_insert_tombstone_race(true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_insert_rechecks_durable_tombstone_after_successful_append() {
        run_peer_insert_tombstone_race(false).await;
    }

    #[tokio::test]
    async fn tombstone_append_failure_refuses_immediately_and_retry_persists_the_row() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let peers = Arc::new(StdMutex::new(HashMap::from([(
            harness.peer_public,
            RendezvousPeerEntry {
                admission: Arc::clone(&harness.admission),
                control: PeerControlHandle { tx: control_tx },
                origin: PeerOrigin::StaticProfile,
            },
        )])));
        let record = LocalTombstoneRecord {
            x25519_pubkey_hex: harness.peer_public.to_hex(),
            enrollment_id: "append-failure".to_string(),
            generation: fed_core::rdv::DecimalString::new("2").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("2").unwrap(),
        };
        let router = AcceptRouter::new(Arc::clone(&harness.store));
        let shutdown = CancellationToken::new();
        harness
            .store
            .fault_hooks()
            .arm(FaultPoint::RdvAppendTombstone);

        apply_tombstone_inner(&harness.store, &peers, &router, &shutdown, &record).await;
        assert!(matches!(
            control_rx.recv().await,
            Some(PeerControl::Tombstone)
        ));
        assert!(
            !harness
                .store
                .rdv_is_tombstoned(harness.peer_public)
                .unwrap(),
            "the injected first append must leave no durable tombstone"
        );
        assert!(router.transiently_tombstoned(harness.peer_public));
        assert!(
            harness.admission.is_tombstoned(),
            "the peer authority must be revoked before the failed append returns"
        );
        let outcome = harness
            .handler(true, 30_000)
            .handle_request(CancellationToken::new(), call_body("mutate"))
            .await;
        assert_eq!(
            outcome,
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_tombstoned".to_string(),
                message: "peer admission was revoked".to_string(),
            },
            "a failed tombstone write must still revoke mutation admission"
        );

        timeout(Duration::from_secs(3), async {
            loop {
                if harness
                    .store
                    .rdv_is_tombstoned(harness.peer_public)
                    .unwrap()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("bounded-backoff retry did not persist the tombstone");
        assert!(!router.transiently_tombstoned(harness.peer_public));
        harness.cleanup();
    }

    fn supersession_tombstone_for_retry_test(
        peer: PublicKey,
        enrollment_id: &str,
        revoke_generation: u64,
        supersession_generation: u64,
    ) -> LocalTombstoneRecord {
        LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: enrollment_id.to_string(),
            generation: DecimalString::new(revoke_generation.to_string()).unwrap(),
            supersession_generation: Some(
                DecimalString::new(supersession_generation.to_string()).unwrap(),
            ),
            issued_at_ms: DecimalString::new(revoke_generation.to_string()).unwrap(),
        }
    }

    #[test]
    fn tombstone_retry_queue_coalesces_identical_records_and_releases_after_drain() {
        let root = temp_dir("tombstone-retry-queue-shape");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peer = DeviceKeypair::generate().unwrap().public();
        let first = supersession_tombstone_for_retry_test(peer, "enrollment-1", 1, 10);
        let second = supersession_tombstone_for_retry_test(peer, "enrollment-2", 2, 30);

        assert!(router.enqueue_tombstone_retry(peer, first.clone()));
        assert!(!router.enqueue_tombstone_retry(peer, first.clone()));
        assert!(!router.enqueue_tombstone_retry(peer, second.clone()));
        assert_eq!(
            router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&peer)
                .cloned(),
            Some(VecDeque::from([first.clone(), second.clone()])),
            "the active record may be queued once as a replay, while a distinct generation must follow it"
        );

        assert_eq!(
            router.next_tombstone_retry(peer, &first),
            Some(second.clone()),
            "completing T1 must coalesce its byte-identical replay and retain distinct T2"
        );
        assert!(
            router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "ownership must remain held while T2 is outstanding"
        );
        assert_eq!(router.next_tombstone_retry(peer, &second), None);
        assert!(
            !router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "ownership may be released only after every distinct record drains"
        );

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn queued_re_revocation_survives_reenrollment_and_restart() {
        let root = temp_dir("tombstone-retry-rerevocation");
        let store_descriptor = descriptor(&root);
        let store = Arc::new(FedStore::open(&store_descriptor).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peers = Arc::new(StdMutex::new(HashMap::new()));
        let shutdown = CancellationToken::new();
        let peer = DeviceKeypair::generate().unwrap().public();
        let first = supersession_tombstone_for_retry_test(peer, "enrollment-1", 1, 10);
        let second = supersession_tombstone_for_retry_test(peer, "enrollment-2", 2, 30);

        store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
        assert!(
            !apply_tombstone_inner(&store, &peers, &router, &shutdown, &first).await,
            "T1 must enter the retry owner after its initial append fails"
        );
        tokio::task::yield_now().await;
        assert!(router
            .inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(&peer));

        assert!(
            apply_tombstone_inner(&store, &peers, &router, &shutdown, &first).await,
            "control replay must persist T1 while its old retry remains asleep"
        );
        assert!(store
            .rdv_record_supersession(peer, 20, "enrollment-2", 20)
            .unwrap());
        let mut repaired = RosterEntry::local(LocalTrust::Verified, 1);
        repaired.reenrollment_enrollment_id = Some("enrollment-2".to_string());
        store.roster_commit(peer, repaired).unwrap();
        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "the re-enrollment watermark must supersede only T1"
        );

        store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
        assert!(
            !apply_tombstone_inner(&store, &peers, &router, &shutdown, &second).await,
            "T2 must take the failed-append path while T1 still owns retry"
        );
        assert_eq!(
            router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&peer)
                .cloned(),
            Some(VecDeque::from([second.clone()])),
            "the newer re-revocation must be queued instead of discarded"
        );

        tokio::time::advance(TOMBSTONE_RETRY_INITIAL).await;
        tokio::task::yield_now().await;
        assert!(
            router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "the owner must remain registered after T1 while queued T2 is pending"
        );
        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "T1 alone must remain superseded before T2's retry runs"
        );

        tokio::time::advance(TOMBSTONE_RETRY_INITIAL).await;
        for _ in 0..10 {
            if store.rdv_is_tombstoned(peer).unwrap() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(store.rdv_is_tombstoned(peer).unwrap());
        assert_eq!(
            store.rdv_tombstones(peer).unwrap(),
            vec![first.clone(), second.clone()],
            "the idempotent T1 replay and distinct T2 must leave exactly two durable rows"
        );
        assert!(
            !router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "the owner must release only after T2 is durable"
        );

        shutdown.cancel();
        drop(router);
        drop(peers);
        drop(store);
        let reopened = FedStore::open(&store_descriptor).unwrap();
        assert!(
            reopened.rdv_is_tombstoned(peer).unwrap(),
            "T2 must survive restart and override the re-enrollment watermark"
        );
        assert_eq!(reopened.rdv_tombstones(peer).unwrap().len(), 2);
        drop(reopened);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn tombstone_retry_shutdown_releases_queued_ownership() {
        let root = temp_dir("tombstone-retry-shutdown");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peers = Arc::new(StdMutex::new(HashMap::new()));
        let shutdown = CancellationToken::new();
        let peer = DeviceKeypair::generate().unwrap().public();
        let record = supersession_tombstone_for_retry_test(peer, "enrollment-1", 1, 10);

        spawn_tombstone_retry(
            Arc::clone(&store),
            peers,
            router.clone(),
            shutdown.clone(),
            peer,
            record,
        );
        tokio::task::yield_now().await;
        assert!(router
            .inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(&peer));

        shutdown.cancel();
        for _ in 0..10 {
            if !router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            !router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "shutdown must release retry ownership"
        );
        assert!(store.rdv_tombstones(peer).unwrap().is_empty());

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn connection_manager_malformed_tombstone_summary_fails_closed() {
        let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let (root, store) = store_with_malformed_tombstone(peer.public_key);
        assert!(
            store.rdv_is_tombstoned(peer.public_key).unwrap(),
            "malformed tombstone history must be represented as a permanent ban"
        );

        // Invariant: malformed durable history fails closed, so the peer is refused.
        assert!(
            ConnectionManager::is_tombstoned(&store, &peer, &PeerAdmission::new()),
            "malformed history must refuse a possibly-revoked peer"
        );

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn transient_tombstones_reconcile_by_generation_not_pubkey_membership() {
        let root = temp_dir("transient-generation-accounting");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peer = DeviceKeypair::generate().unwrap().public();
        let admission = PeerAdmission::new();
        admission.publish_tombstone();
        router.publish_tombstone(peer, Some(3), "enrollment-a");
        router.publish_tombstone(peer, Some(7), "enrollment-b");
        router.confirm_tombstone_durable(peer, Some(3), "enrollment-a");
        assert!(router.transiently_tombstoned(peer));
        assert!(!router.reconcile_tombstone_and_admission(peer, Some(5), &admission));
        assert!(
            router.transiently_tombstoned(peer),
            "a newer pending generation must keep the transient gate closed"
        );
        assert!(router.reconcile_tombstone_and_admission(peer, Some(7), &admission));
        assert!(!router.transiently_tombstoned(peer));
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    /// Fence each refusal in the PRE-SESSION accept gate individually.
    ///
    /// `AcceptRouter::route` runs before any peer session exists, so it is
    /// upstream of every admission conjunction: a peer refused here never
    /// reaches the gates that were fenced separately. It had exactly one test,
    /// covering the malformed-tombstone path, and effect-deletion showed that
    /// test carrying every other refusal on its back -- neutering the local
    /// membership gate, the transient tombstone set, or the durable tombstone
    /// check left the whole workspace green.
    ///
    /// The reason one test could not fence them is ordering: the sole existing
    /// case arrives with a malformed tombstone, so the tombstone check refuses
    /// first and every later guard is shadowed. Each case here satisfies every
    /// guard except the one under test, and the RE-ADMIT between cases is what
    /// proves it -- if some other guard were still refusing, the peer would not
    /// arrive and the refusal above would have proved nothing.
    #[tokio::test]
    async fn accept_router_fences_each_refusal_in_the_pre_session_gate() {
        let peer_key = DeviceKeypair::generate().unwrap();
        let peer_public = peer_key.public();
        let root = temp_dir("accept-router-fences");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        store
            .roster_commit(peer_public, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();

        let local_membership = Arc::new(LocalMembershipAuthority::new());
        local_membership.publish_entry(RosterEntry::local(LocalTrust::Verified, 0));
        let router = AcceptRouter::new_with_roster(
            Arc::clone(&store),
            RosterAuthority::new(),
            Some(Arc::clone(&local_membership)),
        );
        let (accepted_tx, mut accepted_rx) = mpsc::channel(2);
        router.register(peer_public, accepted_tx);

        // Drive a REAL accepted connection through the production path for each
        // case, rather than calling the guards directly.
        async fn admits(
            router: &AcceptRouter,
            rx: &mut mpsc::Receiver<(BoxedSessionStream, NoiseSession)>,
            peer_key: &DeviceKeypair,
        ) -> bool {
            let peer_public = peer_key.public();
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let listener_key = DeviceKeypair::generate().unwrap();
            let listener_public = listener_key.public();
            let pins = [peer_public];
            let accept = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let session = respond(&mut stream, &listener_key, &pins).await.unwrap();
                router.route(stream, session);
            };
            let dial = async {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                let _session = initiate(&mut stream, peer_key, listener_public)
                    .await
                    .unwrap();
            };
            tokio::join!(accept, dial);
            timeout(Duration::from_millis(200), rx.recv()).await.is_ok()
        }

        // Positive control: with every guard satisfied the peer is admitted, so
        // the refusals below cannot be satisfied by a router that refuses all.
        assert!(
            admits(&router, &mut accepted_rx, &peer_key).await,
            "a verified, untombstoned peer must be admitted, or no refusal below \
             means anything"
        );

        // 1. The LOCAL membership gate: this node's own org standing, checked
        //    before anything about the peer.
        local_membership.latch_downgrade(
            RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                roster_version: 9,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(9),
                grant_ref: Some("grant-9".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-9".into()),
                resync_required: false,
            },
            false,
        );
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key).await,
            "an accepted connection must be refused while this node's own \
             membership does not admit new work"
        );
        // Restore strictly newer on both monotonic axes: an entry carrying
        // `membership_epoch: None` over `Some(9)` is silently refused as stale.
        local_membership.publish_entry(RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 10,
            device_epoch: 1,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(10),
            grant_ref: Some("grant-10".into()),
            session_assertion_anchor_ms: Some(10),
            reenrollment_enrollment_id: Some("enrollment-10".into()),
            resync_required: false,
        });
        assert!(
            admits(&router, &mut accepted_rx, &peer_key).await,
            "restoring local membership must re-admit -- otherwise the refusal \
             above came from some OTHER guard"
        );

        // 2. The TRANSIENT roster refusal set, an in-memory fence used while a
        //    durable write is failing.
        router.publish_roster_refusal(peer_public);
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key).await,
            "an accepted connection must be refused while the peer sits in the \
             transient roster-refusal set"
        );
        router.confirm_roster_grant(peer_public);
        assert!(
            admits(&router, &mut accepted_rx, &peer_key).await,
            "clearing the transient refusal must re-admit"
        );

        // 3. The TRANSIENT tombstone set: the in-memory fence held while a
        //    revocation's durable write is still pending. This is the guard the
        //    pre-existing malformed-tombstone test could never reach, because
        //    that peer has no roster entry at all and the roster guard refuses
        //    first -- the shadowing this whole sweep exists to find.
        router.publish_tombstone_locked(peer_public, Some(5), "enrollment-5");
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key).await,
            "an accepted connection must be refused while a revocation is held in \
             the transient tombstone set, before its durable write lands"
        );
        router.confirm_tombstone_durable(peer_public, Some(5), "enrollment-5");
        assert!(
            admits(&router, &mut accepted_rx, &peer_key).await,
            "clearing the transient tombstone must re-admit"
        );

        // 4. The DURABLE tombstone, with every other guard satisfied -- unlike
        //    the malformed-history test, whose peer is refused by the roster
        //    guard before the tombstone lookup decides anything.
        store
            .rdv_append_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer_public.to_hex(),
                enrollment_id: "enrollment-9".to_string(),
                generation: DecimalString::from(1u64),
                supersession_generation: Some(DecimalString::from(9u64)),
                issued_at_ms: DecimalString::from(1u64),
            })
            .unwrap();
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key).await,
            "an accepted connection must be refused once the peer is durably \
             tombstoned"
        );

        // 5. The ROSTER authority: a peer whose durable entry is no longer
        //    verified. Runs last because the tombstone above is durable and
        //    one-way, and this guard refuses independently of it.
        store
            .roster_commit(peer_public, RosterEntry::local(LocalTrust::Pending, 1))
            .unwrap();
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key).await,
            "an accepted connection must be refused once the peer's roster entry \
             is no longer verified"
        );

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn accept_router_malformed_tombstone_summary_refuses_accepted_connection() {
        let peer_key = DeviceKeypair::generate().unwrap();
        let peer_public = peer_key.public();
        let (root, store) = store_with_malformed_tombstone(peer_public);
        assert!(
            store.rdv_is_tombstoned(peer_public).unwrap(),
            "malformed tombstone history must be represented as a permanent ban"
        );

        let router = AcceptRouter::new(Arc::clone(&store));
        let (accepted_tx, mut accepted_rx) = mpsc::channel(1);
        router.register(peer_public, accepted_tx);

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let listener_key = DeviceKeypair::generate().unwrap();
        let listener_public = listener_key.public();
        let pins = [peer_public];
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let session = respond(&mut stream, &listener_key, &pins).await.unwrap();
            router.route(stream, session);
        };
        let dial = async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let _session = initiate(&mut stream, &peer_key, listener_public)
                .await
                .unwrap();
        };
        tokio::join!(accept, dial);

        // Invariant: malformed durable history fails closed, so the peer is refused.
        assert!(
            timeout(Duration::from_millis(100), accepted_rx.recv())
                .await
                .is_err(),
            "an accepted connection must not reach a peer with malformed tombstone history"
        );

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    // This test stays in this in-crate module because it must construct the
    // private ActivePeerSession and close the private PeerControlHandle channel
    // that ConnectionManager selects on. Moving it to tests/ would lose access
    // to that real control_rx edge and would risk replacing it with an unrelated
    // task-abort stand-in.
    #[tokio::test]
    async fn closed_peer_control_channel_does_not_trip_active_session_reaper() {
        const KEEPALIVE_MS: u64 = 1_000;
        const STALENESS_WINDOW: Duration = Duration::from_millis(KEEPALIVE_MS * 3);
        const ASSERTION_WINDOW: Duration = Duration::from_millis(KEEPALIVE_MS * 6);
        assert!(ASSERTION_WINDOW > STALENESS_WINDOW);

        let (mut active, right_task) = active_tcp_session(KEEPALIVE_MS).await;
        let (_accepted_tx, mut accepted_rx) = mpsc::channel(1);
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let control_handle = PeerControlHandle { tx: control_tx };
        let shutdown = CancellationToken::new();

        assert!(
            timeout(
                ASSERTION_WINDOW,
                wait_active_event(&mut active, &mut accepted_rx, &mut control_rx, &shutdown),
            )
            .await
            .is_err(),
            "the managed session closed before the control channel was dropped"
        );

        drop(control_handle);
        assert!(
            control_rx.is_closed(),
            "dropping the handle closes control_rx"
        );

        assert!(
            timeout(
                ASSERTION_WINDOW,
                wait_active_event(&mut active, &mut accepted_rx, &mut control_rx, &shutdown),
            )
            .await
            .is_err(),
            "closed control_rx must not make ConnectionManager leave the established session"
        );

        active.handle.bye(SHUTDOWN_BYE).await.unwrap();
        let close = match wait_active_event(
            &mut active,
            &mut accepted_rx,
            &mut control_rx,
            &shutdown,
        )
        .await
        {
            ActiveEvent::SessionClosed(reason) => reason,
            ActiveEvent::Accepted(_, _) => panic!("accepted duplicate session after bye"),
            ActiveEvent::AcceptedClosed => panic!("accepted channel closed after bye"),
            ActiveEvent::Control(_) => panic!("control command received after bye"),
            ActiveEvent::ControlClosed => panic!("control channel closed after bye"),
            ActiveEvent::Shutdown => panic!("shutdown won after bye"),
        };
        assert!(
            matches!(close, CloseReason::LocalBye { ref code } if code == SHUTDOWN_BYE),
            "managed side must close only from explicit teardown, got {close:?}"
        );
        let right_close = right_task.await.unwrap();
        assert!(
            matches!(right_close, CloseReason::PeerBye { ref code } if code == SHUTDOWN_BYE),
            "peer side must see only explicit teardown, got {right_close:?}"
        );
    }

    #[tokio::test]
    async fn split_brain_guard_detects_live_link_without_active_owner() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let active: Option<ActivePeerSession> = None;
        assert!(
            link_has_live_session_without_manager_owner(&active, &harness.link_handle),
            "guard must fire when PeerLink has a live session but ConnectionManager has no owner"
        );

        let empty_link = PeerLinkHandle::new();
        assert!(
            !link_has_live_session_without_manager_owner(&active, &empty_link),
            "guard must stay silent when no live PeerLink session exists"
        );
        harness.cleanup();
    }

    async fn active_tcp_session(
        keepalive_ms: u64,
    ) -> (ActivePeerSession, tokio::task::JoinHandle<CloseReason>) {
        let left_key = DeviceKeypair::generate().unwrap();
        let right_key = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let left_pub = left_key.public();
        let right_pub = right_key.public();

        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.set_nodelay(true);
            let pinned = [left_pub];
            let mut noise = respond(&mut stream, &right_key, &pinned).await.unwrap();
            let ours = params("right", INC_B, &[FEATURE_EFFECTS_V1], keepalive_ms);
            let negotiated = exchange_hello(&mut stream, &mut noise, &ours)
                .await
                .unwrap();
            (stream, noise, negotiated, ours)
        };

        let dial = async {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _ = stream.set_nodelay(true);
            let mut noise = initiate(&mut stream, &left_key, right_pub).await.unwrap();
            let ours = params(
                "left",
                "1777d7c4-4245-476a-b5b0-658f375c8df6",
                &[FEATURE_EFFECTS_V1],
                keepalive_ms,
            );
            let negotiated = exchange_hello(&mut stream, &mut noise, &ours)
                .await
                .unwrap();
            (stream, noise, negotiated, ours)
        };

        let ((left_stream, left_noise, left_negotiated, left_params), right) =
            tokio::join!(dial, accept);
        let (right_stream, right_noise, right_negotiated, right_params) = right;
        let left = active_from_driver(
            Box::new(left_stream),
            left_noise,
            left_negotiated,
            left_params,
            left_pub,
        );
        let right = close_task_from_driver(
            Box::new(right_stream),
            right_noise,
            right_negotiated,
            right_params,
        );
        (left, right)
    }

    async fn established_session(
        carrier: ArbitrationCarrier,
        keepalive_ms: u64,
        local_attempt_id: &str,
    ) -> (
        BoxedSessionStream,
        NoiseSession,
        NegotiatedSession,
        HelloParams,
        PublicKey,
        tokio::task::JoinHandle<CloseReason>,
    ) {
        let left_key = DeviceKeypair::generate().unwrap();
        let right_key = DeviceKeypair::generate().unwrap();
        let left_pub = left_key.public();
        let right_pub = right_key.public();
        let left_params = {
            let mut params = params(
                "left",
                "1777d7c4-4245-476a-b5b0-658f375c8df6",
                &[FEATURE_EFFECTS_V1],
                keepalive_ms,
            );
            params.connection_attempt_id = Some(local_attempt_id.to_string());
            params
        };
        let right_params = params("right", INC_B, &[FEATURE_EFFECTS_V1], keepalive_ms);

        match carrier {
            ArbitrationCarrier::Tcp => {
                let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
                let addr = listener.local_addr().unwrap();
                let accept = async {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let _ = stream.set_nodelay(true);
                    let pinned = [left_pub];
                    let mut noise = respond(&mut stream, &right_key, &pinned).await.unwrap();
                    let negotiated = exchange_hello(&mut stream, &mut noise, &right_params)
                        .await
                        .unwrap();
                    (stream, noise, negotiated, right_params)
                };
                let dial = async {
                    let mut stream = TcpStream::connect(addr).await.unwrap();
                    let _ = stream.set_nodelay(true);
                    let mut noise = initiate(&mut stream, &left_key, right_pub).await.unwrap();
                    let negotiated = exchange_hello(&mut stream, &mut noise, &left_params)
                        .await
                        .unwrap();
                    (stream, noise, negotiated, left_params)
                };
                let ((left_stream, left_noise, left_negotiated, left_params), right) =
                    tokio::join!(dial, accept);
                let (right_stream, right_noise, right_negotiated, right_params) = right;
                let right = close_task_from_driver(
                    Box::new(right_stream),
                    right_noise,
                    right_negotiated,
                    right_params,
                );
                (
                    Box::new(left_stream) as BoxedSessionStream,
                    left_noise,
                    left_negotiated,
                    left_params,
                    left_pub,
                    right,
                )
            }
            ArbitrationCarrier::Ws => {
                let (left_raw, right_raw) = tokio::io::duplex(1 << 20);
                let mut left_stream = WsCarrier::new(
                    WebSocketStream::from_raw_socket(left_raw, Role::Client, None).await,
                );
                let mut right_stream = WsCarrier::new(
                    WebSocketStream::from_raw_socket(right_raw, Role::Server, None).await,
                );
                let pinned = [left_pub];
                let (left_noise, right_noise) = tokio::join!(
                    initiate(&mut left_stream, &left_key, right_pub),
                    respond(&mut right_stream, &right_key, &pinned),
                );
                let (mut left_noise, mut right_noise) = (left_noise.unwrap(), right_noise.unwrap());
                let (left_negotiated, right_negotiated) = tokio::join!(
                    exchange_hello(&mut left_stream, &mut left_noise, &left_params),
                    exchange_hello(&mut right_stream, &mut right_noise, &right_params),
                );
                let right = close_task_from_driver(
                    Box::new(right_stream),
                    right_noise,
                    right_negotiated.unwrap(),
                    right_params,
                );
                (
                    Box::new(left_stream) as BoxedSessionStream,
                    left_noise,
                    left_negotiated.unwrap(),
                    left_params,
                    left_pub,
                    right,
                )
            }
        }
    }

    #[tokio::test]
    async fn tcp_and_ws_double_win_keeps_one_survivor_and_never_byes_it() {
        let (
            active_stream,
            active_noise,
            active_negotiated,
            active_params,
            initiator_pubkey,
            tcp_peer,
        ) = established_session(
            ArbitrationCarrier::Tcp,
            1_000,
            "0000000000000000000000000000000a",
        )
        .await;
        let mut active = active_from_driver(
            active_stream,
            active_noise,
            active_negotiated,
            active_params,
            initiator_pubkey,
        );
        active.candidate.connection_attempt_id_hex =
            Some("0000000000000000000000000000000a".to_string());

        let (mut ws_stream, mut ws_noise, _ws_negotiated, _ws_params, _, ws_peer) =
            established_session(
                ArbitrationCarrier::Ws,
                1_000,
                "0000000000000000000000000000000b",
            )
            .await;
        let losing_candidate = SessionCandidate {
            is_rekey_replacement: false,
            connection_attempt_id_hex: Some("0000000000000000000000000000000b".to_string()),
            initiator_pubkey,
        };

        assert_eq!(
            choose_session_winner(&active.candidate, &losing_candidate).unwrap(),
            SessionWinner::First,
            "the lower attempt id must keep the tcp winner even when the challenger is ws"
        );

        send_bye_frame(
            &mut ws_stream,
            &mut ws_noise,
            DUPLICATE_SESSION_BYE,
            "duplicate session lost deterministic arbitration",
        )
        .await;
        let ws_close = ws_peer.await.unwrap();
        assert!(
            matches!(ws_close, CloseReason::PeerBye { ref code } if code == DUPLICATE_SESSION_BYE),
            "the ws challenger must receive the duplicate-session bye, got {ws_close:?}"
        );
        assert!(
            timeout(Duration::from_millis(250), tcp_peer).await.is_err(),
            "the surviving tcp session must not receive a duplicate-session bye"
        );
        active.handle.bye(SHUTDOWN_BYE).await.unwrap();
        let _ = active.task.await.unwrap();
    }

    fn active_from_driver(
        stream: BoxedSessionStream,
        noise: NoiseSession,
        negotiated: NegotiatedSession,
        params: HelloParams,
        initiator_pubkey: PublicKey,
    ) -> ActivePeerSession {
        let (driver, handle, events) =
            SessionDriver::new(stream, noise, negotiated.clone(), params);
        let candidate = SessionCandidate {
            is_rekey_replacement: false,
            connection_attempt_id_hex: None,
            initiator_pubkey,
        };
        ActivePeerSession {
            candidate,
            handle,
            task: close_task(driver, events),
            carrier: CarrierKind::Tcp,
            negotiated,
        }
    }

    fn close_task_from_driver(
        stream: BoxedSessionStream,
        noise: NoiseSession,
        negotiated: NegotiatedSession,
        params: HelloParams,
    ) -> tokio::task::JoinHandle<CloseReason> {
        let (driver, handle, events) = SessionDriver::new(stream, noise, negotiated, params);
        close_task_holding_handle(driver, events, handle)
    }

    fn close_task<S: SessionStream + 'static>(
        driver: SessionDriver<S>,
        events: mpsc::Receiver<SessionEvent>,
    ) -> tokio::task::JoinHandle<CloseReason> {
        close_task_inner(driver, events, None)
    }

    fn close_task_holding_handle<S: SessionStream + 'static>(
        driver: SessionDriver<S>,
        events: mpsc::Receiver<SessionEvent>,
        handle: SessionHandle,
    ) -> tokio::task::JoinHandle<CloseReason> {
        close_task_inner(driver, events, Some(handle))
    }

    fn close_task_inner<S: SessionStream + 'static>(
        driver: SessionDriver<S>,
        mut events: mpsc::Receiver<SessionEvent>,
        keepalive_handle: Option<SessionHandle>,
    ) -> tokio::task::JoinHandle<CloseReason> {
        let driver_task = tokio::spawn(driver.run());
        tokio::spawn(async move {
            let _keepalive_handle = keepalive_handle;
            loop {
                match events.recv().await {
                    Some(SessionEvent::Closed(reason)) => {
                        driver_task.await.unwrap();
                        return reason;
                    }
                    Some(SessionEvent::Frame(_)) | Some(SessionEvent::Watermark(_)) => {}
                    None => {
                        driver_task.await.unwrap();
                        return CloseReason::Transport {
                            what: "session event stream ended before close".to_string(),
                        };
                    }
                }
            }
        })
    }

    #[test]
    fn e_topology_higher_pubkey_dials_public_but_not_relay() {
        // The slice-E deadlock: the NAT'd device has the LOWER pubkey and the
        // public device has the HIGHER pubkey. The higher-pubkey side is NOT the
        // relay initiator (may_initiate_relay = false), yet under the reachability
        // -scoped rule (design v2.1 §5.4) it MUST still dial the peer's discovered
        // PUBLIC candidate — that is the only physically-available direct path.
        let may_initiate_relay = false; // higher pubkey = not the relay opener
        assert!(
            dial_permitted(
                DirectCandidateKind::Rendezvous(CandidateKind::Public),
                may_initiate_relay
            ),
            "higher-pubkey device must dial a discovered public candidate"
        );
        assert!(
            dial_permitted(
                DirectCandidateKind::Rendezvous(CandidateKind::Lan),
                may_initiate_relay
            ),
            "lan candidate is reachability-scoped too, not order-gated"
        );
        // Relay stays reserved for the lower-pubkey initiator: a paid pipe has
        // exactly one opener. The higher-pubkey side must NOT open one.
        assert!(
            !dial_permitted(
                DirectCandidateKind::Rendezvous(CandidateKind::Relay),
                may_initiate_relay
            ),
            "relay establishment stays gated to the lower-pubkey initiator"
        );
        // The lower-pubkey side may open relay (and everything else).
        assert!(dial_permitted(
            DirectCandidateKind::Rendezvous(CandidateKind::Relay),
            true
        ));
        // Static profile addresses are always dialable (phase-2 parity).
        assert!(dial_permitted(DirectCandidateKind::StaticProfile, false));
    }

    #[tokio::test]
    async fn remote_noise_error_falls_through_to_later_valid_candidate() {
        let local = Arc::new(DeviceKeypair::generate().unwrap());
        let peer = DeviceKeypair::generate().unwrap();
        let peer_key = peer.public();
        let store =
            Arc::new(FedStore::open(&descriptor(&temp_dir("noise-fallback-store"))).unwrap());

        let garbage_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let garbage_addr = garbage_listener.local_addr().unwrap();
        let garbage_server = tokio::spawn(async move {
            let (mut stream, _) = garbage_listener.accept().await.unwrap();
            stream.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        });

        let valid_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let valid_addr = valid_listener.local_addr().unwrap();
        let local_public = local.public();
        let valid_server = tokio::spawn(async move {
            let (mut stream, _) = valid_listener.accept().await.unwrap();
            respond(&mut stream, &peer, &[local_public]).await.unwrap()
        });

        let candidates = vec![
            DirectCandidate {
                kind: DirectCandidateKind::Rendezvous(CandidateKind::Public),
                provenance: Some(CandidateProvenance::Observed),
                addr: Some(garbage_addr.to_string()),
                source: CandidateSource::LiveOffer,
            },
            DirectCandidate {
                kind: DirectCandidateKind::Rendezvous(CandidateKind::Public),
                provenance: Some(CandidateProvenance::Observed),
                addr: Some(valid_addr.to_string()),
                source: CandidateSource::LiveOffer,
            },
        ];
        let raw = timeout(
            Duration::from_secs(2),
            ConnectionManager::dial_candidates_with(
                local,
                Arc::clone(&store),
                peer_key,
                "noise-fallback-peer".to_string(),
                &candidates,
                None,
                PeerAdmission::new_for_peer(
                    Arc::new(HealthState::default()),
                    "noise-fallback-peer".to_string(),
                    DEFAULT_MAX_BODY_BYTES,
                ),
            ),
        )
        .await
        .expect("candidate plan timed out");
        assert!(raw.is_some(), "the later valid endpoint must establish");
        garbage_server.await.unwrap();
        timeout(Duration::from_secs(1), valid_server)
            .await
            .expect("the later valid endpoint was not contacted")
            .unwrap();
    }

    #[test]
    fn candidate_refresh_wake_retries_without_failed_dial_backoff() {
        let refreshed = classify_dial_control(PeerControl::CandidatesRefreshed);
        assert!(matches!(
            refreshed,
            DialControlAction::Retry(PeerControl::CandidatesRefreshed)
        ));

        let tombstone = classify_dial_control(PeerControl::Tombstone);
        assert!(matches!(
            tombstone,
            DialControlAction::Retry(PeerControl::Tombstone)
        ));

        // A live cold-establish drill remains the integration boundary for measuring
        // wake-to-dial latency because ConnectionManager requires a daemon connection.
    }

    #[test]
    fn dormant_candidate_filter_keeps_public_and_gates_relay_by_pubkey_order() {
        let candidates = CandidateSet {
            direct: vec![
                DirectCandidate {
                    source: CandidateSource::LiveOffer,
                    kind: DirectCandidateKind::Rendezvous(CandidateKind::Relay),
                    provenance: Some(CandidateProvenance::Observed),
                    addr: None,
                },
                DirectCandidate {
                    source: CandidateSource::LiveOffer,
                    kind: DirectCandidateKind::Rendezvous(CandidateKind::Public),
                    provenance: Some(CandidateProvenance::Observed),
                    addr: Some("203.0.113.10:7447".to_string()),
                },
            ],
        };

        // Normal establishment and dormant reconnect both consume this filtered
        // list, so a non-preferred relay initiator must never receive the relay.
        let higher_pubkey = filter_dialable_candidates(&candidates, false, None);
        assert_eq!(
            higher_pubkey
                .iter()
                .map(|candidate| candidate.kind)
                .collect::<Vec<_>>(),
            vec![DirectCandidateKind::Rendezvous(CandidateKind::Public)]
        );

        let lower_pubkey = filter_dialable_candidates(&candidates, true, None);
        assert_eq!(
            lower_pubkey
                .iter()
                .map(|candidate| candidate.kind)
                .collect::<Vec<_>>(),
            vec![
                DirectCandidateKind::Rendezvous(CandidateKind::Public),
                DirectCandidateKind::Rendezvous(CandidateKind::Relay),
            ]
        );
    }

    #[test]
    fn expired_rendezvous_candidate_is_excluded_from_dial_plan() {
        let now = unix_now_ms();
        let candidate = Candidate {
            kind: CandidateKind::Public,
            provenance: CandidateProvenance::Observed,
            addr: Some("8.8.8.9:7841".to_string()),
            generation: DecimalString::new("1").unwrap(),
            observed_at_ms: DecimalString::new((now + 100_000).to_string()).unwrap(),
            expires_at_ms: DecimalString::new((now + 110_000).to_string()).unwrap(),
        };
        let planned = rendezvous_direct_candidates(
            &[candidate],
            true,
            CandidateSource::LiveOffer,
            now.saturating_sub(20_000),
            now,
        );
        assert!(planned.is_empty());
    }

    #[tokio::test]
    async fn live_offer_expiry_survives_repeated_candidate_refreshes() {
        let (root, shared) = catalog_test_shared("live-offer-expiry", vec![]);
        let mut manager = registry_test_manager(shared);
        let candidate = Candidate {
            kind: CandidateKind::Public,
            provenance: CandidateProvenance::Observed,
            addr: Some("8.8.8.10:7841".to_string()),
            generation: DecimalString::new("1").unwrap(),
            observed_at_ms: DecimalString::new("1000").unwrap(),
            expires_at_ms: DecimalString::new("1040").unwrap(),
        };
        let mut active = None;
        let mut dormant = None;
        manager
            .apply_control(
                PeerControl::LiveCandidates(vec![candidate]),
                &mut active,
                &mut dormant,
            )
            .await;

        let received_at_ms = manager.live_offers[0].received_at_ms;
        let first_refresh = CandidateSet::refresh_at(
            &manager.runtime.shared,
            manager.peer(),
            &manager.live_offers,
            received_at_ms,
        );
        assert_eq!(manager.dialable_candidates(&first_refresh).len(), 1);

        let second_refresh = CandidateSet::refresh_at(
            &manager.runtime.shared,
            manager.peer(),
            &manager.live_offers,
            received_at_ms + 41,
        );
        assert!(manager.dialable_candidates(&second_refresh).is_empty());

        manager.runtime.shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn relay_candidate_without_addr_survives_plan_and_order_gate() {
        let now = unix_now_ms();
        let candidate = Candidate {
            kind: CandidateKind::Relay,
            provenance: CandidateProvenance::Observed,
            addr: None,
            generation: DecimalString::new("1").unwrap(),
            observed_at_ms: DecimalString::new("1700000000000").unwrap(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        };
        let planned =
            rendezvous_direct_candidates(&[candidate], true, CandidateSource::LiveOffer, now, now);
        assert_eq!(planned.len(), 1);
        assert_eq!(
            planned[0].kind,
            DirectCandidateKind::Rendezvous(CandidateKind::Relay)
        );
        assert!(planned[0].addr.is_none());
        assert!(dial_permitted(planned[0].kind, true));
        assert!(!dial_permitted(planned[0].kind, false));
    }

    #[test]
    fn double_dial_arbitration_picks_one_survivor_on_both_ends() {
        // Under the reachability-scoped rule both sides may dial each other's
        // public candidates, so simultaneous completion is MORE likely than under
        // the old sole-initiator gate. The no-flap safety property is owned by
        // handshake-time arbitration: for a genuine double-dial each dialer minted
        // a distinct attempt-id, so the lower attempt-id wins DETERMINISTICALLY and
        // both ends converge on the SAME physical session.
        let laptop = PublicKey([0x99; 32]);
        let box_key = PublicKey([0x68; 32]);
        let a_laptop = "0000000000000000000000000000000a".to_string();
        let a_box = "0000000000000000000000000000000b".to_string(); // a_laptop < a_box

        // Laptop's view: active = the session laptop initiated; prepared = the one
        // box initiated to laptop.
        let laptop_active = SessionCandidate {
            is_rekey_replacement: false,
            connection_attempt_id_hex: Some(a_laptop.clone()),
            initiator_pubkey: laptop,
        };
        let box_to_laptop = SessionCandidate {
            is_rekey_replacement: false,
            connection_attempt_id_hex: Some(a_box.clone()),
            initiator_pubkey: box_key,
        };
        // Box's view: active = the session box initiated; prepared = laptop's.
        let box_active = SessionCandidate {
            is_rekey_replacement: false,
            connection_attempt_id_hex: Some(a_box),
            initiator_pubkey: box_key,
        };
        let laptop_to_box = SessionCandidate {
            is_rekey_replacement: false,
            connection_attempt_id_hex: Some(a_laptop),
            initiator_pubkey: laptop,
        };

        // Laptop keeps its own (First); box keeps the prepared laptop-initiated one
        // (Second). Both ends therefore retain the SAME physical session (the one
        // laptop initiated, lower attempt-id) — exactly one survivor, zero flap.
        assert_eq!(
            choose_session_winner(&laptop_active, &box_to_laptop).unwrap(),
            SessionWinner::First
        );
        assert_eq!(
            choose_session_winner(&box_active, &laptop_to_box).unwrap(),
            SessionWinner::Second
        );
    }

    #[test]
    fn close_classification_keeps_dormant_fail_loud_separate() {
        assert_eq!(
            classify_close(
                &CloseReason::LocalBye {
                    code: SHUTDOWN_BYE.to_string()
                },
                CarrierKind::Tcp,
            ),
            SessionCloseClass::Graceful
        );
        assert_eq!(
            classify_close(
                &CloseReason::PeerBye {
                    code: "fed_duplicate_session".to_string()
                },
                CarrierKind::Tcp,
            ),
            SessionCloseClass::Partition
        );
        assert_eq!(
            classify_close(&CloseReason::Stale, CarrierKind::Tcp),
            SessionCloseClass::Partition
        );
        assert_eq!(
            classify_close(
                &CloseReason::Transport {
                    what: "io reset".to_string()
                },
                CarrierKind::RelayWs,
            ),
            SessionCloseClass::Partition
        );
        assert_eq!(
            classify_close(
                &CloseReason::TransportClosed { code: Some(4010) },
                CarrierKind::RelayWs,
            ),
            SessionCloseClass::Partition
        );
        for code in [None, Some(1000), Some(4001), Some(4008)] {
            assert_eq!(
                classify_close(&CloseReason::TransportClosed { code }, CarrierKind::RelayWs),
                SessionCloseClass::Partition,
                "relay close code {code:?} must fail closed"
            );
        }
        assert_eq!(
            classify_close(
                &CloseReason::TransportClosed { code: Some(4000) },
                CarrierKind::RelayWs,
            ),
            SessionCloseClass::Dormant
        );
        assert!(
            std::panic::catch_unwind(|| classify_close(
                &CloseReason::TransportClosed { code: Some(4000) },
                CarrierKind::Tcp,
            ))
            .is_err(),
            "a forged TCP close code 4000 must fail loud"
        );
    }

    fn negotiated_for_incarnation(incarnation: &str) -> NegotiatedSession {
        NegotiatedSession {
            version: 1,
            peer_max_body_bytes: 16 * 1024 * 1024,
            peer_max_in_flight: 64,
            peer_keepalive_interval_ms: 1_000,
            peer_incarnation: incarnation.to_string(),
            peer_ledger_epoch: "peer-ledger-epoch".to_string(),
            peer_features: vec![FEATURE_EFFECTS_V1.to_string()],
            peer_connection_attempt_id: None,
        }
    }

    fn outbound_catalog(generation: u64) -> OutboundFrame {
        OutboundFrame {
            header_json: catalog_header(generation),
            body: Vec::new(),
        }
    }

    async fn wait_for_parked(gate: &DormantDemandGate, expected: usize) {
        timeout(Duration::from_secs(1), async {
            loop {
                if gate.parked_len() == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("parked demand count did not reach expected value");
    }

    fn insert_unsettled_effect(harness: &Harness, seq: u64) -> EffectRef {
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq,
        };
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                "peer-ledger-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        effect
    }

    fn spawn_test_reconciliation(
        store: Arc<FedStore>,
        peer_fp: String,
        peer_ledger_epoch: String,
        handle: SessionHandle,
        pending: PendingStatusQueries,
        owner: Option<RecoveryOwner>,
    ) -> tokio::task::JoinHandle<ReconcileResult> {
        let admission = owner
            .as_ref()
            .map(|owner| Arc::clone(&owner.admission))
            .unwrap_or_else(PeerAdmission::new);
        tokio::spawn(async move {
            let permit = RecoveryPermit::acquire(Arc::new(Mutex::new(()))).await;
            reconcile_peer(
                store,
                peer_fp,
                peer_ledger_epoch,
                handle,
                pending,
                RecoveryContext { owner, admission },
                &permit,
            )
            .await
        })
    }

    fn spawn_status_result_pump(
        mut events: mpsc::Receiver<SessionEvent>,
        pending: PendingStatusQueries,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                if let SessionEvent::Frame(frame) = event {
                    if let FedHeader::EffectStatusResult {
                        effect,
                        status,
                        k,
                        body_omitted,
                        ledger_complete,
                        ledger_epoch,
                    } = frame.header
                    {
                        if let Some(answer) = StatusQueryAnswer::from_wire(
                            status,
                            k,
                            body_omitted,
                            ledger_complete,
                            ledger_epoch,
                            frame.body,
                        ) {
                            if let Some(reply) = pending.lock().await.remove(&effect) {
                                let _ = reply.send(answer);
                            }
                        }
                    }
                }
            }
        })
    }

    async fn send_not_found_status(
        harness: &mut Harness,
        effect: &EffectRef,
        ledger_complete: bool,
    ) {
        send_not_found_status_at_epoch(harness, effect, "peer-ledger-epoch", ledger_complete).await;
    }

    async fn send_not_found_status_at_epoch(
        harness: &mut Harness,
        effect: &EffectRef,
        ledger_epoch: &str,
        ledger_complete: bool,
    ) {
        let header = effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            ledger_epoch,
            EffectStatusKind::NotFound,
            None,
            false,
            ledger_complete,
        );
        let frame = encode_frame(&header, &[]);
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frame)
            .await
            .unwrap();
    }

    #[test]
    fn dormant_health_is_degraded_not_failing() {
        let health = HealthState::default();
        health.set_dormant("peer-a", Instant::now() + Duration::from_secs(30));
        assert_eq!(health.status(), (false, true));
        let snapshot = health.snapshot();
        assert_eq!(snapshot["peers"]["peer-a"]["tunnel"], "dormant");
        assert!(snapshot["peers"]["peer-a"]["deadline_unix_ms"].is_u64());
        assert!(snapshot["peers"]["peer-a"].get("carrier").is_none());
    }

    #[test]
    fn idle_listener_awaiting_dial_is_ok_not_failing() {
        // An accept-only peer (e.g. a phone that dials in) parks in
        // `awaiting_dial` forever by design while it waits for the remote to
        // dial. That idle steady state is NEUTRAL, not a failure: no dial
        // attempt has failed (genuine failures surface as `dialing` transitions
        // and `closed:<reason>`). The module must report Ok, not Failing — a
        // Failing self-report is one policy step from a supervisor reap that
        // would drop the listener mid-connect.
        //
        // MUTATION CHECK: classifying `awaiting_dial` as DOWN (instead of
        // NEUTRAL) makes down_count == 1 here, which flips all_down to true and
        // reports Failing — turning this assertion RED.
        let health = HealthState::default();
        health.set("peer-a", "awaiting_dial");
        assert_eq!(health.status(), (false, false));
        // The per-peer tunnel detail stays visible to operators via the snapshot.
        assert_eq!(
            health.snapshot()["peers"]["peer-a"]["tunnel"],
            "awaiting_dial"
        );
    }

    /// A configured peer must appear in the health map from the moment its
    /// runtime is DECLARED, not from its first report.
    ///
    /// Drives the real `add_peer_runtime` rather than poking `HealthState`
    /// directly: the seeding lives there, so a test that calls `health.set`
    /// itself would pass with the production call deleted -- it would assert
    /// that the map stores what you put in it, which was never in doubt.
    ///
    /// Before this, the only production insertion was inside the dial loop, so a
    /// peer whose runtime had not reached it was absent from the map and
    /// `status()` aggregated over whoever had reported: a vacuous universal,
    /// "all peers are fine" computed over the peers that showed up.
    #[tokio::test]
    async fn health_enumerates_declared_peers_not_reporting_ones() {
        let (root, shared) = catalog_test_shared("health-declared", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = Arc::new(RendezvousRuntime::new(Arc::clone(&shared), router));
        let peer_public = DeviceKeypair::generate().unwrap().public();

        // No dial, no report -- only declaration.
        let _peer_runtime = runtime.add_peer_runtime(
            peer_for_tombstone_test(peer_public),
            PeerOrigin::StaticProfile,
        );

        // MUTATION CHECK: delete the `health.set(...)` seeding in
        // add_peer_runtime and this row is absent, because nothing else inserts
        // before the dial loop runs.
        let snapshot = shared.health.snapshot();
        let peers = snapshot["peers"].as_object().expect("peers is an object");
        assert_eq!(
            peers.len(),
            1,
            "a declared peer must be enumerated before it reports"
        );
        let (name, entry) = peers.iter().next().expect("the declared peer");
        assert_eq!(
            entry["tunnel"], "awaiting_dial",
            "declared peer {name} must start in the honest waiting state"
        );

        // The verdict stays honest: a declared-but-unstarted peer is NEUTRAL, so
        // seeding cannot fabricate a Failing report for a peer that simply has
        // not started yet. Waiting is not failing.
        assert_eq!(shared.health.status(), (false, false));

        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn awaiting_dial_plus_established_is_ok() {
        // A working tunnel plus a parked listener is a fully healthy module: the
        // awaiting_dial peer is neutral and does not degrade the verdict. Before
        // the three-way classification this reported Degraded, because any tunnel
        // that was not literally "established" counted as degraded.
        let health = HealthState::default();
        health.set_established("peer-a", CarrierKind::Tcp);
        health.set("peer-b", "awaiting_dial");
        assert_eq!(health.status(), (false, false));
    }

    #[test]
    fn closed_peer_still_fails_when_alone() {
        // A genuine tunnel failure with no working tunnel is still Failing: the
        // down_count > 0 guard in the Failing verdict is preserved.
        let health = HealthState::default();
        health.set("peer-a", "closed:stale");
        assert_eq!(health.status(), (true, true));
    }

    #[test]
    fn closed_plus_awaiting_dial_is_still_failing() {
        // A closed peer alongside a parked listener is STILL Failing, not
        // Degraded. Reasoning: available == 0 (the closed peer is DOWN and the
        // awaiting_dial peer is only NEUTRAL — neither offers a working tunnel)
        // and down_count > 0 (the closed peer is a real failure). The neutral
        // parked peer does not rescue the verdict: there is no working tunnel and
        // a real failure exists, so the module honestly reports Failing.
        // Neutrality only protects the all-parked idle-listener case, never a
        // module with an actual down peer.
        let health = HealthState::default();
        health.set("peer-a", "closed:stale");
        health.set("peer-b", "awaiting_dial");
        assert_eq!(health.status(), (true, true));
    }

    #[test]
    fn health_snapshot_exposes_closed_gate_and_poisoned_epoch() {
        let health = Arc::new(HealthState::default());
        health.set_established("peer-a", CarrierKind::Tcp);
        let authority = PeerAdmission::new_for_peer(
            Arc::clone(&health),
            "peer-a".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );

        // The operator view must change in the same synchronous transition that closes the gate.
        authority.close("recovery incomplete");
        authority.poison_epoch("poisoned-epoch");
        let snapshot = health.snapshot();
        assert_eq!(snapshot["peers"]["peer-a"]["gate_closed"], true);
        assert_eq!(
            snapshot["peers"]["peer-a"]["gate_closed_reason"],
            "recovery incomplete"
        );
        assert_eq!(
            snapshot["peers"]["peer-a"]["poisoned_ledger_epoch"],
            "poisoned-epoch"
        );
    }

    #[test]
    fn ledger_capacity_health_is_informational_and_warns_only_for_defined_conditions() {
        let health = HealthState::default();
        health.set_established("peer-a", CarrierKind::Tcp);
        health.set_ledger_capacity("peer-a", 100, 20, 5);
        let snapshot = health.snapshot();
        let capacity = &snapshot["peers"]["peer-a"]["ledger_capacity"];
        assert_eq!(capacity["capacity_ratio"], 5.0);
        assert_eq!(capacity["guaranteed_concurrent_admissions"], 5);
        assert!(capacity.get("warnings").is_none());
        assert_eq!(health.status(), (false, false));

        health.observe_reservation_driven_ledger_full("peer-a");
        let snapshot = health.snapshot();
        let capacity = &snapshot["peers"]["peer-a"]["ledger_capacity"];
        assert_eq!(capacity["reservation_full_observed"], true);
        assert!(
            capacity.get("warnings").is_none(),
            "capacity equal to the local execution target is not a warning"
        );

        health.set_ledger_capacity("peer-a", 100, 20, 6);
        health.observe_reservation_driven_ledger_full("peer-a");
        let snapshot = health.snapshot();
        assert_eq!(
            snapshot["peers"]["peer-a"]["ledger_capacity"]["warnings"][0],
            "observed_reservation_pressure_below_execution_target"
        );
        assert_eq!(health.status(), (false, false));
    }

    #[test]
    fn body_cap_above_quota_warns_without_closing_health_gate() {
        let health = HealthState::default();
        health.set_established("peer-a", CarrierKind::Tcp);
        health.set_ledger_capacity("peer-a", 10, 20, 4);
        let snapshot = health.snapshot();
        let capacity = &snapshot["peers"]["peer-a"]["ledger_capacity"];
        assert_eq!(capacity["capacity_ratio"], 0.5);
        assert_eq!(capacity["guaranteed_concurrent_admissions"], 0);
        assert_eq!(
            capacity["warnings"][0],
            "peer_body_cap_exceeds_ledger_byte_quota"
        );
        assert_eq!(snapshot["peers"]["peer-a"]["gate_closed"], false);
        assert_eq!(health.status(), (false, false));
    }

    #[tokio::test]
    async fn sentinel_poison_immediately_fences_live_authority_and_health() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: harness.store.next_seq().unwrap(),
        };
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                "ledger-peer",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", b"recorded")
            .unwrap();
        let pending = pending_status_queries();
        let pump = spawn_status_result_pump(
            harness.events.take().expect("events not yet taken"),
            Arc::clone(&pending),
        );
        let owner = RecoveryOwner {
            peer_fp: harness.peer_fp.clone(),
            admission: Arc::clone(&harness.admission),
            outbound: Arc::clone(&harness.outbound),
        };
        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            "ledger-peer".to_string(),
            harness.handle.clone(),
            pending,
            Some(owner),
        );
        assert_eq!(
            match harness.next_peer_frame(Duration::from_secs(1)).await.header {
                FedHeader::EffectStatus { effect } => effect,
                other => panic!("expected sentinel query, got {other:?}"),
            },
            effect
        );
        send_not_found_status_at_epoch(&mut harness, &effect, "ledger-peer", true).await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Incomplete);

        // Durable poison publication must synchronously revoke the carrying session and status.
        assert!(harness.handle.send(outbound_catalog(99)).await.is_err());
        let snapshot = harness.health.snapshot();
        assert_eq!(snapshot["peers"]["peer"]["gate_closed"], true);
        assert_eq!(
            snapshot["peers"]["peer"]["poisoned_ledger_epoch"],
            "ledger-peer"
        );
        pump.abort();
        harness.cleanup();
    }

    #[test]
    fn health_snapshot_tracks_active_carrier_only() {
        let health = HealthState::default();
        health.set_established("peer-a", CarrierKind::Tcp);
        let snapshot = health.snapshot();
        assert_eq!(snapshot["peers"]["peer-a"]["tunnel"], "established");
        assert_eq!(snapshot["peers"]["peer-a"]["carrier"], "direct");

        health.set_established("peer-a", CarrierKind::RelayWs);
        let snapshot = health.snapshot();
        assert_eq!(snapshot["peers"]["peer-a"]["carrier"], "relay");

        health.set("peer-a", "closed:partition");
        let snapshot = health.snapshot();
        assert!(snapshot["peers"]["peer-a"].get("carrier").is_none());
    }

    #[tokio::test]
    async fn r1_dormant_close_retains_mutating_intent_for_recovery() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });

        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, mutating, _) = take_call(frame);
        assert_eq!(mutating, Some(true));
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert!(
            matches!(
                classify_close(
                    &CloseReason::TransportClosed { code: Some(4000) },
                    CarrierKind::RelayWs,
                ),
                SessionCloseClass::Dormant
            ),
            "the test must enter the same dormant classification as the runtime"
        );

        let _gate = harness
            .link_handle
            .enter_dormant(Instant::now() + Duration::from_secs(5), 64);
        assert!(
            harness.outbound.lock().await.contains_key(&effect),
            "dormant must retain the in-flight reply slot for later recovery"
        );
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent",
            "dormant must not settle or fail an unsettled intent"
        );

        task.abort();
        let _ = task.await;
        harness.outbound.lock().await.remove(&effect);
        harness.cleanup();
    }

    #[test]
    fn non_dormant_reconnect_recovery_is_synchronous_after_first_session() {
        assert_eq!(
            activation_recovery_for_next_session(false),
            ActivationRecovery::Background,
            "first connect must stay immediate because this run has no prior session to reconcile"
        );
        assert_eq!(
            activation_recovery_for_next_session(true),
            ActivationRecovery::SynchronousReconnect,
            "a non-dormant reconnect must replay recovery before startup traffic"
        );
        let root = temp_dir("recreated-runtime-recovery-classifier");
        let store = FedStore::open(&descriptor(&root)).unwrap();
        let peer_fp = "recreated-runtime-peer";
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .send_log_intent(
                peer_fp,
                INC_B,
                "peer-ledger-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        let fresh_authority = PeerAdmission::new();
        let durable_unsettled = store.send_log_has_unsettled_for_peer(peer_fp).unwrap();
        let sentinel_present = store
            .send_log_has_recorded_for_epoch(peer_fp, "peer-ledger-epoch")
            .unwrap();
        assert_eq!(
            activation_recovery_for_state(
                false,
                durable_unsettled,
                sentinel_present,
                fresh_authority.obligations_clear(),
            ),
            ActivationRecovery::SynchronousReconnect,
            "a recreated runtime must recover durable rows before opening its fresh authority"
        );
        assert_eq!(
            activation_recovery_for_state(false, false, false, false),
            ActivationRecovery::SynchronousReconnect,
            "first-connect recovery-owned guards must force the startup barrier"
        );
        assert!(ActivationRecovery::SynchronousReconnect.is_synchronous());
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn reconnect_classification_skips_the_redundant_sentinel_existence_read() {
        let (root, shared) = catalog_test_shared("reconnect-sentinel-skip", Vec::new());
        let mut manager = registry_test_manager(Arc::clone(&shared));
        let peer_fp = manager.peer().public_key.fingerprint();
        let peer_epoch = "peer-ledger-epoch";
        let sentinel = EffectRef {
            incarnation: shared.store.incarnation().to_string(),
            seq: 1,
        };
        shared
            .store
            .send_log_intent(&peer_fp, INC_B, peer_epoch, &sentinel, "remote", "mutate")
            .unwrap();
        let large_body = vec![0x5a; 1024 * 1024];
        shared
            .store
            .send_log_settle(&sentinel, "response", &large_body)
            .unwrap();

        assert_eq!(shared.store.send_log_sentinel_read_counts(), (0, 0));
        let first_sentinel_present =
            manager.recorded_sentinel_present_for_activation(&peer_fp, peer_epoch);
        assert!(first_sentinel_present);
        assert_eq!(
            activation_recovery_for_state(false, false, first_sentinel_present, true),
            ActivationRecovery::SynchronousReconnect,
            "a first connect with a recorded sentinel must retain the synchronous barrier"
        );
        assert_eq!(shared.store.send_log_sentinel_read_counts(), (1, 0));

        manager.has_connected_before = true;
        let reconnect_sentinel_present =
            manager.recorded_sentinel_present_for_activation(&peer_fp, peer_epoch);
        assert!(!reconnect_sentinel_present);
        assert_eq!(
            activation_recovery_for_state(true, false, reconnect_sentinel_present, true),
            ActivationRecovery::SynchronousReconnect,
            "has_connected_before must preserve synchronous recovery without a sentinel scan"
        );
        assert_eq!(
            shared.store.send_log_sentinel_read_counts(),
            (1, 0),
            "ordinary reconnect classification must not touch the durable sentinel"
        );

        drop(manager);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn first_clean_activation_does_not_reconcile_a_live_armed_intent() {
        let root = temp_dir("first-clean-activation");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let peer_key = DeviceKeypair::generate().unwrap();
        let local_public = local_key.public();
        let peer_public = peer_key.public();
        let peer_fp = peer_public.fingerprint();
        let raw_profile = format!(
            r#"{{
              "device_key_path": "/tmp/fed-test.key",
              "listen_addr": "127.0.0.1:7841",
              "peers": [{{
                "name": "peer",
                "public_key_hex": "{}",
                "expose": [{{"module":"remote","tool":"mutate"}}],
                "bind_identity": {{
                  "project_root": ".",
                  "harness": "fed-test",
                  "session": "first-clean-activation"
                }}
              }}]
            }}"#,
            peer_public.to_hex()
        );
        let profile = Profile::parse(&raw_profile, local_public).unwrap();
        let peer = Arc::new(
            Profile::parse(&raw_profile, local_public)
                .unwrap()
                .peers
                .into_iter()
                .next()
                .unwrap(),
        );
        let (mut local_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
        let pinned_local = [local_public];
        let (local_noise, peer_noise) = tokio::join!(
            initiate(&mut local_stream, &local_key, peer_public),
            respond(&mut peer_stream, &peer_key, &pinned_local),
        );
        let (mut local_noise, mut peer_noise) = (local_noise.unwrap(), peer_noise.unwrap());
        let local_hello = params("local", store.incarnation(), &[FEATURE_EFFECTS_V1], 1_000);
        let peer_hello = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let (local_negotiated, peer_negotiated) = tokio::join!(
            exchange_hello(&mut local_stream, &mut local_noise, &local_hello),
            exchange_hello(&mut peer_stream, &mut peer_noise, &peer_hello),
        );
        let local_negotiated = local_negotiated.unwrap();
        let peer_negotiated = peer_negotiated.unwrap();
        let mut peer_wire = ActivationPeer {
            stream: peer_stream,
            noise: peer_noise,
            assembler: FrameAssembler::new(peer_negotiated.peer_max_body_bytes as usize),
            pending: VecDeque::new(),
        };

        let health = Arc::new(HealthState::default());
        let shutdown = CancellationToken::new();
        let shared = Arc::new(Shared {
            keypair: local_key,
            profile,
            store: Arc::clone(&store),
            roster: RosterAuthority::new(),
            local_membership: LocalMembershipAuthority::new(),
            catalog: CatalogClient::new(&root.join("missing-connection.json")),
            catalog_tx: new_catalog_watch(),
            active_peers: Default::default(),
            catalog_hub_wake: Default::default(),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: root.join("missing-connection.json"),
            own_module_id: "fed-test".to_string(),
            health: Arc::clone(&health),
            shutdown: shutdown.clone(),
            catalog_parse_permits: new_catalog_parse_permits(),
            startup_buffer_budget: new_startup_buffer_budget(),
        });
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let admission = PeerAdmission::new_for_peer(
            Arc::clone(&health),
            peer.name.clone(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let runtime = PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        };
        let mut manager = ConnectionManager::new(runtime);
        let durable_unsettled = store.send_log_has_unsettled_for_peer(&peer_fp).unwrap();
        let sentinel_present = store
            .send_log_has_recorded_for_epoch(&peer_fp, &local_negotiated.peer_ledger_epoch)
            .unwrap();
        let recovery = activation_recovery_for_state(
            manager.has_connected_before,
            durable_unsettled,
            sentinel_present,
            manager.link.admission.obligations_clear(),
        );
        assert_eq!(recovery, ActivationRecovery::Background);
        let prepared = PreparedSession {
            stream: Box::new(local_stream),
            noise: local_noise,
            negotiated: local_negotiated,
            ours: local_hello,
            candidate: SessionCandidate {
                is_rekey_replacement: false,
                connection_attempt_id_hex: None,
                initiator_pubkey: local_public,
            },
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
        };
        let active = manager
            .activate_prepared_with_recovery(prepared, recovery, None)
            .await
            .expect("clean first activation must install");

        let handler = Arc::new(ReexportHandler {
            session: manager.link.session.clone(),
            admission: Arc::clone(&manager.link.admission),
            health: Arc::clone(&health),
            peer_name: "peer".to_string(),
            outbound: Arc::clone(&manager.link.outbound),
            store: Arc::clone(&store),
            peer_fp: peer_fp.clone(),
            remote_module: "remote".to_string(),
            route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
            tool_modes: HashMap::from([("mutate".to_string(), WireExecutionMode::Mutating)]),
            ops_modes: HashMap::new(),
            mutating_lane: Arc::clone(&manager.runtime.mutating_lane),
            deadline_ms: 5_000,
            provider_generation: 0,
            metadata_parse_count: AtomicU64::new(0),
        });
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeTransmitTokenMint, move || {
                let _ = entered_tx.send(());
                release_rx.recv().expect("transmit release dropped");
            });
        let call = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        entered_rx.await.unwrap();
        let rows = store.send_log_unsettled_for_peer(&peer_fp).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "intent");
        assert!(
            peer_wire
                .no_effect_frame_for(Duration::from_millis(100))
                .await,
            "a clean first activation must not reconcile or transmit the parked live intent"
        );

        release_tx.send(()).unwrap();
        let frame = peer_wire.next_effect_frame(Duration::from_secs(1)).await;
        let effect = match frame.header {
            FedHeader::Call {
                effect,
                mutating: Some(true),
                ..
            } => effect,
            other => panic!("expected exactly one mutating call, got {other:?}"),
        };
        peer_wire.send_terminal(&effect, b"recorded").await;
        assert_eq!(
            call.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"recorded".to_vec())
        );
        assert_eq!(
            store.send_log_get(&effect).unwrap().unwrap().state,
            "recorded"
        );
        assert!(
            peer_wire
                .no_effect_frame_for(Duration::from_millis(100))
                .await,
            "the parked mutation must produce neither a duplicate call nor effect_status"
        );

        peer_wire.send_bye().await;
        timeout(Duration::from_secs(1), active.task)
            .await
            .expect("activated session did not close")
            .unwrap();
        shutdown.cancel();
        drop(manager);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    // This unit test drives reconcile_peer directly: it proves that recovery
    // emits an effect_status query for an unsettled row and settles from
    // the answer. It does NOT prove that PeerSession::run holds catalog/call
    // traffic behind the SynchronousReconnect startup barrier; that ordering
    // path needs Shared plus a live daemon and is covered by the
    // integration-level settle-on-reconnect test suite.
    #[tokio::test]
    async fn peer_session_close_event_cancels_pending_status_query() {
        async fn assert_close_cancels(startup: bool) {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let pending = pending_status_queries();
            let effect = EffectRef {
                incarnation: INC_B.to_string(),
                seq: if startup { 71 } else { 72 },
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            pending.lock().await.insert(effect, reply_tx);
            let (startup_barrier, _barrier_guard) = if startup {
                let (barrier_tx, barrier_rx) = oneshot::channel();
                (
                    Some(StartupBarrier {
                        done: barrier_rx,
                        pending_status: Arc::clone(&pending),
                    }),
                    Some(barrier_tx),
                )
            } else {
                (None, None)
            };
            let (session, events, _dispatch, link) = harness.peer_session(startup_barrier, None);
            if !startup {
                link.pending_status
                    .lock()
                    .await
                    .extend(pending.lock().await.drain());
            }
            let session_task = tokio::spawn(session.run(events));
            tokio::task::yield_now().await;
            harness.send_peer_bye("test_session_close").await;

            // Both real PeerSession loops must wake reconciliation well before its 10-second timeout.
            assert!(timeout(Duration::from_millis(500), reply_rx)
                .await
                .expect("pending reconciliation was not cancelled promptly")
                .is_err());
            timeout(Duration::from_secs(1), session_task)
                .await
                .expect("peer session did not observe close")
                .unwrap();
            harness.cleanup();
        }

        assert_close_cancels(true).await;
        assert_close_cancels(false).await;
    }

    #[tokio::test]
    async fn reconcile_peer_emits_effect_status_query_for_unsettled_rows() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let pump = spawn_status_result_pump(
            harness.events.take().expect("events not yet taken"),
            Arc::clone(&pending),
        );
        let recovery_effect = insert_unsettled_effect(&harness, 99);

        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            "peer-ledger-epoch".to_string(),
            harness.handle.clone(),
            Arc::clone(&pending),
            None,
        );
        let query = harness.next_peer_frame(Duration::from_secs(1)).await;
        assert!(matches!(
            query.header,
            FedHeader::EffectStatus { effect: ref queried } if queried == &recovery_effect
        ));

        send_not_found_status(&mut harness, &recovery_effect, true).await;
        timeout(Duration::from_secs(1), recovery)
            .await
            .expect("recovery should finish")
            .unwrap();
        assert_eq!(
            harness
                .store
                .send_log_get(&recovery_effect)
                .unwrap()
                .unwrap()
                .state,
            "not_sent",
            "a complete NotFound answer should settle the recovered row"
        );
        pump.abort();
        harness.cleanup();
    }

    // R2 (double-reconnect racing recovery must not double-run reconcile).
    // Unit-reachable proof is STRUCTURAL: recovery_barrier holds the per-peer
    // recovery_lock across reconcile_peer, so a second concurrent barrier for
    // the same peer blocks on that lock. Driving two real concurrent reconnects
    // needs a ConnectionManager (behind a live daemon Shared) plus a WsCarrier
    // that can re-emit a 4000 close — E/H-tier, exercised for real by the H
    // idle-teardown-mid-effect drill. Here we assert the ordering invariant the
    // lock guarantees: the lock is taken BEFORE reconciliation begins.
    #[tokio::test]
    async fn r2_recovery_barrier_takes_lock_before_reconcile() {
        let lock = Arc::new(Mutex::new(()));
        let first = RecoveryPermit::acquire(Arc::clone(&lock)).await;
        let (entered_tx, mut entered_rx) = oneshot::channel();
        let contender = tokio::spawn(async move {
            let _second = RecoveryPermit::acquire(lock).await;
            let _ = entered_tx.send(());
        });

        // The final scan and every competing reconcile share one exclusive permit.
        assert!(timeout(Duration::from_millis(50), &mut entered_rx)
            .await
            .is_err());
        drop(first);
        timeout(Duration::from_secs(1), entered_rx)
            .await
            .unwrap()
            .unwrap();
        contender.await.unwrap();
    }

    // R3 (grace-expiry racing a successful reconnect resolves to ONE outcome).
    // The real transition owner is ConnectionManager::run_dormant_turn, whose
    // single tokio::select! makes the race structurally single-owner — but it is
    // behind a live-daemon Shared, so the unit-reachable surface here is the
    // PeerLink SLOT dimension only: whichever arm wins, the slot ends either
    // installed-with-one-live-handle (promote) or cleared-with-none (expiry),
    // never a half-installed slot. The EXHAUSTIVE post-transition proof over ALL
    // dimensions (slot + retained providers + reconnect timer) against a real
    // relay 4000 is a named H-drill acceptance item (see docs/phase-3-plan.md H).
    #[tokio::test]
    async fn r3_dormant_resolution_has_single_visible_slot_outcome() {
        for promote_wins in [true, false] {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let link = PeerLinkHandle::new();
            let gate = link.enter_dormant(Instant::now() + Duration::from_secs(5), 1);
            let parked = tokio::spawn({
                let link = link.clone();
                async move {
                    link.send_with_deadline(outbound_catalog(301), Duration::from_secs(2))
                        .await
                }
            });
            wait_for_parked(&gate, 1).await;

            if promote_wins {
                link.install(harness.handle.clone());
                assert!(
                    link.current().is_some(),
                    "promote winner must install exactly one live handle"
                );
                parked.await.unwrap().unwrap();
                let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
                assert!(matches!(
                    frame.header,
                    FedHeader::Catalog { generation: 301 }
                ));
            } else {
                link.clear();
                assert!(
                    link.current().is_none(),
                    "expiry winner must leave no live handle installed"
                );
                assert_eq!(parked.await.unwrap(), Err(PeerLinkSendError::Closed));
            }
            harness.cleanup();
        }
    }

    fn dormant_relay_test_manager(
        label: &str,
    ) -> (PathBuf, Arc<Shared>, ConnectionManager, DeviceKeypair) {
        let (root, shared) = catalog_test_shared(label, Vec::new());
        let peer_key = DeviceKeypair::generate().unwrap();
        let peer = Arc::new(peer_for_tombstone_test(peer_key.public()));
        let admission = PeerAdmission::new_for_peer(
            Arc::clone(&shared.health),
            peer.name.clone(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let manager = ConnectionManager::new(PeerRuntime {
            shared: Arc::clone(&shared),
            peer,
            origin: PeerOrigin::StaticProfile,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        });
        (root, shared, manager, peer_key)
    }

    fn dormant_relay_state(manager: &ConnectionManager, deadline: Instant) -> DormantPeerState {
        manager
            .runtime
            .shared
            .health
            .set_dormant(&manager.peer().name, deadline);
        DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: negotiated_for_incarnation(INC_B),
            demand_gate: manager.link.enter_dormant(deadline, 1),
        }
    }

    fn dormant_relay_ticket(peer: PublicKey) -> RelayGrantTicket {
        RelayGrantTicket {
            account_id: "test-account".to_string(),
            relay_base_url: "ws://127.0.0.1:1".to_string(),
            allow_insecure_relay: true,
            grant: fed_core::rdv::RelayGrant {
                server_seq: DecimalString::from(1),
                pipe_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
                relay_url: "ws://127.0.0.1:1/v1/pipe/01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
                pipe_token: "test-token".to_string(),
                side: fed_core::rdv::PipeSide::B,
                peer: peer.to_hex(),
                issued_at_ms: DecimalString::from(1),
                expires_at_ms: DecimalString::from(60_001),
            },
        }
    }

    fn peer_link_is(link: &PeerLink, expected: &str) -> bool {
        matches!(
            (
                &*link
                    .session
                    .state
                    .lock()
                    .expect("peer link session slot poisoned"),
                expected
            ),
            (PeerLinkState::Down, "down")
                | (PeerLinkState::Dormant(_), "dormant")
                | (PeerLinkState::Active(_), "active")
        )
    }

    async fn relay_target_raw_connection(
        manager: &ConnectionManager,
        peer_key: DeviceKeypair,
    ) -> (RawConnection, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let local_key = Arc::clone(&manager.runtime.shared.keypair);
        let local_public = local_key.public();
        let peer_public = peer_key.public();
        let peer_params = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let peer_task = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut noise = initiate(&mut stream, &peer_key, local_public)
                .await
                .unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &peer_params)
                .await
                .unwrap();
            let session = close_task_from_driver(Box::new(stream), noise, negotiated, peer_params);
            let _ = session.await;
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let noise = respond(&mut stream, &local_key, &[peer_public])
            .await
            .unwrap();
        (
            RawConnection {
                stream: Box::new(stream),
                noise,
                local_attempt_id: None,
                source: CandidateSource::LiveOffer,
                carrier: CarrierKind::RelayWs,
            },
            peer_task,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_relay_grant_cannot_overrun_the_grace_deadline() {
        let (root, shared, mut manager, peer_key) =
            dormant_relay_test_manager("dormant-relay-deadline");
        let deadline = Instant::now() + Duration::from_millis(150);
        let dormant = dormant_relay_state(&manager, deadline);
        let retained_link = Arc::clone(&manager.link);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        let ticket = dormant_relay_ticket(peer_key.public());
        let transition = tokio::spawn(async move {
            manager
                .apply_control_to_dormant(PeerControl::RelayGrant(Box::new(ticket)), dormant)
                .await
        });

        timeout(Duration::from_secs(1), entered_rx)
            .await
            .expect("dormant relay attempt did not start")
            .unwrap();
        let transition = timeout(Duration::from_secs(2), transition)
            .await
            .expect("unredeemed relay grant overran the dormant deadline")
            .unwrap();
        assert!(matches!(transition, DormantTransition::Cleared));
        assert!(
            result_tx.send(None).is_err(),
            "relay attempt was not cancelled"
        );
        assert!(peer_link_is(&retained_link, "down"));
        assert_eq!(
            shared.health.snapshot()["peers"]["tombstone-test-peer"]["tunnel"],
            "closed:dormant_grace_elapsed"
        );

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn expired_dormant_relay_grant_partitions_before_dialing() {
        let (root, shared, mut manager, peer_key) =
            dormant_relay_test_manager("expired-dormant-relay-grant");
        let deadline = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let dormant = dormant_relay_state(&manager, deadline);
        let (entered_tx, mut entered_rx) = oneshot::channel();
        let (_result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);

        let transition = timeout(
            Duration::from_secs(1),
            manager.apply_control_to_dormant(
                PeerControl::RelayGrant(Box::new(dormant_relay_ticket(peer_key.public()))),
                dormant,
            ),
        )
        .await
        .expect("expired dormant relay grant did not partition promptly");
        assert!(matches!(transition, DormantTransition::Cleared));
        assert!(
            entered_rx.try_recv().is_err(),
            "expired grant started a dial"
        );
        assert!(peer_link_is(&manager.link, "down"));

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn failed_dormant_relay_grant_within_grace_restores_dormant() {
        let (root, shared, mut manager, peer_key) =
            dormant_relay_test_manager("failed-dormant-relay-grant");
        let deadline = Instant::now() + Duration::from_secs(1);
        let dormant = dormant_relay_state(&manager, deadline);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        assert!(result_tx.send(None).is_ok());

        let transition = manager
            .apply_control_to_dormant(
                PeerControl::RelayGrant(Box::new(dormant_relay_ticket(peer_key.public()))),
                dormant,
            )
            .await;
        entered_rx.await.unwrap();
        let DormantTransition::Remain(restored) = transition else {
            panic!("in-grace relay failure did not restore dormant state");
        };
        assert_eq!(restored.deadline, deadline);
        assert!(peer_link_is(&manager.link, "dormant"));

        manager.partition_dormant("test cleanup").await;
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_relay_grant_within_grace_still_promotes() {
        let (root, shared, mut manager, peer_key) =
            dormant_relay_test_manager("successful-dormant-relay-grant");
        let peer_public = peer_key.public();
        let (raw, peer_task) = relay_target_raw_connection(&manager, peer_key).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        let dormant = dormant_relay_state(&manager, deadline);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        assert!(result_tx.send(Some(raw)).is_ok());

        let transition = timeout(
            Duration::from_secs(2),
            manager.apply_control_to_dormant(
                PeerControl::RelayGrant(Box::new(dormant_relay_ticket(peer_public))),
                dormant,
            ),
        )
        .await
        .expect("in-grace dormant relay reconnect did not finish");
        entered_rx.await.unwrap();
        let DormantTransition::Promoted(active) = transition else {
            panic!("in-grace dormant relay reconnect did not promote");
        };
        assert!(peer_link_is(&manager.link, "active"));
        assert_eq!(manager.link.session.install_count(), 1);

        active.task.abort();
        let _ = active.task.await;
        manager.link.teardown_reachable_close().await;
        peer_task.abort();
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_deadline_cancels_a_blocked_hello_and_partitions_promptly() {
        let root = temp_dir("dormant-hello-deadline");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let peer_key = DeviceKeypair::generate().unwrap();
        let local_public = local_key.public();
        let peer_public = peer_key.public();
        let raw_profile = format!(
            r#"{{
              "device_key_path": "/tmp/fed-test.key",
              "listen_addr": "127.0.0.1:7841",
              "peers": [{{
                "name": "peer",
                "public_key_hex": "{}",
                "expose": [{{"module":"remote","tool":"mutate"}}],
                "bind_identity": {{
                  "project_root": ".",
                  "harness": "fed-test",
                  "session": "dormant-hello"
                }}
              }}]
            }}"#,
            peer_public.to_hex()
        );
        let profile = Profile::parse(&raw_profile, local_public).unwrap();
        let peer = Arc::new(
            Profile::parse(&raw_profile, local_public)
                .unwrap()
                .peers
                .into_iter()
                .next()
                .unwrap(),
        );
        let health = Arc::new(HealthState::default());
        let shutdown = CancellationToken::new();
        let shared = Arc::new(Shared {
            keypair: Arc::clone(&local_key),
            profile,
            store: Arc::clone(&store),
            roster: RosterAuthority::new(),
            local_membership: LocalMembershipAuthority::new(),
            catalog: CatalogClient::new(&root.join("missing-connection.json")),
            catalog_tx: new_catalog_watch(),
            active_peers: Default::default(),
            catalog_hub_wake: Default::default(),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: root.join("missing-connection.json"),
            own_module_id: "fed-test".to_string(),
            health: Arc::clone(&health),
            shutdown: shutdown.clone(),
            catalog_parse_permits: new_catalog_parse_permits(),
            startup_buffer_budget: new_startup_buffer_budget(),
        });
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let mut manager = ConnectionManager::new(PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission: PeerAdmission::new_for_peer(
                Arc::clone(&health),
                "peer".to_string(),
                DEFAULT_MAX_BODY_BYTES,
            ),
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        });

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let noise = respond(&mut stream, &peer_key, &[local_public])
                .await
                .unwrap();
            (stream, noise)
        };
        let dial = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let noise = initiate(&mut stream, &local_key, peer_public)
                .await
                .unwrap();
            (stream, noise)
        };
        let ((stream, noise), peer_side) = tokio::join!(dial, accept);
        let peer_hold = tokio::spawn(async move {
            let _peer_side = peer_side;
            std::future::pending::<()>().await;
        });
        let deadline = Instant::now() + Duration::from_millis(100);
        let dormant = DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: NegotiatedSession {
                version: 4,
                peer_max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                peer_max_in_flight: DEFAULT_MAX_IN_FLIGHT,
                peer_keepalive_interval_ms: 1_000,
                peer_incarnation: INC_B.to_string(),
                peer_ledger_epoch: "peer-ledger-epoch".to_string(),
                peer_features: vec![FEATURE_EFFECTS_V1.to_string()],
                peer_connection_attempt_id: None,
            },
            demand_gate: manager.link.enter_dormant(deadline, 1),
        };
        let raw = RawConnection {
            stream: Box::new(stream),
            noise,
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
        };
        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        manager.set_before_hello_wait(entered_tx, release_rx);
        let transition =
            tokio::spawn(async move { manager.prepare_and_promote_dormant(dormant, raw).await });
        entered_rx.await.unwrap();
        let transition = tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(100),
            transition,
        )
        .await
        .expect("blocked HELLO continuation did not stop at the grace deadline")
        .unwrap();
        assert!(matches!(transition, DormantTransition::Cleared));
        assert_eq!(
            health.snapshot()["peers"]["peer"]["tunnel"],
            "closed:dormant_grace_elapsed"
        );

        peer_hold.abort();
        shutdown.cancel();
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_deadline_covers_recovery_and_prevents_late_install() {
        let root = temp_dir("dormant-recovery-deadline");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let peer_key = DeviceKeypair::generate().unwrap();
        let local_public = local_key.public();
        let peer_public = peer_key.public();
        let raw_profile = format!(
            r#"{{
              "device_key_path": "/tmp/fed-test.key",
              "listen_addr": "127.0.0.1:7841",
              "peers": [{{
                "name": "peer",
                "public_key_hex": "{}",
                "expose": [{{"module":"remote","tool":"mutate"}}],
                "bind_identity": {{
                  "project_root": ".",
                  "harness": "fed-test",
                  "session": "dormant-deadline"
                }}
              }}]
            }}"#,
            peer_public.to_hex()
        );
        let profile = Profile::parse(&raw_profile, local_public).unwrap();
        let peer = Arc::new(
            Profile::parse(&raw_profile, local_public)
                .unwrap()
                .peers
                .into_iter()
                .next()
                .unwrap(),
        );

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer_hello = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let local_hello = params(
            "local",
            "1777d7c4-4245-476a-b5b0-658f375c8df6",
            &[FEATURE_EFFECTS_V1],
            1_000,
        );
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut noise = respond(&mut stream, &peer_key, &[local_public])
                .await
                .unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &peer_hello)
                .await
                .unwrap();
            (tokio::spawn(close_task_from_driver(
                Box::new(stream),
                noise,
                negotiated,
                peer_hello,
            )),)
        };
        let dial = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut noise = initiate(&mut stream, &local_key, peer_public)
                .await
                .unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &local_hello)
                .await
                .unwrap();
            (stream, noise, negotiated)
        };
        let ((stream, noise, negotiated), (peer_task,)) = tokio::join!(dial, accept);

        let health = Arc::new(HealthState::default());
        let shutdown = CancellationToken::new();
        let shared = Arc::new(Shared {
            keypair: local_key,
            profile,
            store: Arc::clone(&store),
            roster: RosterAuthority::new(),
            local_membership: LocalMembershipAuthority::new(),
            catalog: CatalogClient::new(&root.join("missing-connection.json")),
            catalog_tx: new_catalog_watch(),
            active_peers: Default::default(),
            catalog_hub_wake: Default::default(),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: root.join("missing-connection.json"),
            own_module_id: "fed-test".to_string(),
            health: Arc::clone(&health),
            shutdown: shutdown.clone(),
            catalog_parse_permits: new_catalog_parse_permits(),
            startup_buffer_budget: new_startup_buffer_budget(),
        });
        let (accepted_tx, accepted_rx) = mpsc::channel(1);
        let (control_tx, control_rx) = mpsc::channel(1);
        let admission = PeerAdmission::new_for_peer(
            Arc::clone(&health),
            peer.name.clone(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let runtime = PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        };
        let mut manager = ConnectionManager::new(runtime);
        let deadline = Instant::now() + Duration::from_millis(100);
        let demand_gate = manager.link.enter_dormant(deadline, 1);
        let dormant = DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: negotiated.clone(),
            demand_gate,
        };
        let prepared = PreparedSession {
            stream: Box::new(stream),
            noise,
            negotiated,
            ours: local_hello,
            candidate: SessionCandidate {
                is_rekey_replacement: false,
                connection_attempt_id_hex: None,
                initiator_pubkey: local_public,
            },
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
        };

        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        manager.set_before_recovery_wait(entered_tx, release_rx);
        let retained_link = Arc::clone(&manager.link);
        let promotion =
            tokio::spawn(async move { manager.promote_dormant(dormant, prepared).await });
        entered_rx.await.unwrap();

        let transition = tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(100),
            promotion,
        )
        .await
        .expect("dormant recovery did not stop at the grace deadline")
        .unwrap();
        assert!(matches!(transition, DormantTransition::Cleared));
        assert!(retained_link.session.current().is_none());
        assert_eq!(
            retained_link.session.install_count(),
            0,
            "an expired dormant continuation must never reach final session install"
        );
        let snapshot = health.snapshot();
        assert_eq!(
            snapshot["peers"]["peer"]["tunnel"],
            "closed:dormant_grace_elapsed"
        );

        drop(accepted_tx);
        drop(control_tx);
        shutdown.cancel();
        peer_task.abort();
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn dormant_send_registers_waiter_before_observing_the_link_state() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let link = PeerLinkHandle::new();
        link.enter_dormant(Instant::now() + Duration::from_secs(2), 1);
        link.set_after_snapshot_hook({
            let link = link.clone();
            let handle = harness.handle.clone();
            move || link.install(handle)
        });

        link.send_with_deadline(outbound_catalog(302), Duration::from_millis(250))
            .await
            .expect("install notification between state-check and await must not be lost");
        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        assert!(matches!(
            frame.header,
            FedHeader::Catalog { generation: 302 }
        ));
        harness.cleanup();
    }

    #[tokio::test]
    async fn dormant_peer_link_parks_demand_and_caps_queue() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let link = PeerLinkHandle::new();
        let gate = link.enter_dormant(Instant::now() + Duration::from_secs(5), 2);

        let first = tokio::spawn({
            let link = link.clone();
            async move {
                link.send_with_deadline(outbound_catalog(101), Duration::from_secs(2))
                    .await
            }
        });
        let second = tokio::spawn({
            let link = link.clone();
            async move {
                link.send_with_deadline(outbound_catalog(102), Duration::from_secs(2))
                    .await
            }
        });
        wait_for_parked(&gate, 2).await;

        let overflow = link
            .send_with_deadline(outbound_catalog(103), Duration::from_secs(2))
            .await;
        assert_eq!(overflow, Err(PeerLinkSendError::Busy));
        assert_eq!(gate.parked_len(), 2, "overflow must not grow the queue");

        link.install(harness.handle.clone());
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        let one = harness.next_peer_frame(Duration::from_secs(1)).await;
        let two = harness.next_peer_frame(Duration::from_secs(1)).await;
        let mut generations = [one, two]
            .into_iter()
            .map(|frame| match frame.header {
                FedHeader::Catalog { generation } => generation,
                other => panic!("expected catalog frame after dormant replay, got {other:?}"),
            })
            .collect::<Vec<_>>();
        generations.sort_unstable();
        assert_eq!(generations, vec![101, 102]);
        harness.cleanup();
    }

    // R4 (revoke/tombstone during dormant tears the peer down and refuses
    // reconnect). The real path is close_active_for_tombstone's dormant arm,
    // which calls teardown_reachable_close and takes the dormant state — behind
    // a live-daemon ConnectionManager, so unit-unreachable. What IS unit-reachable
    // is the SLOT-CLEAR SEMANTICS that teardown relies on: clearing the link
    // fails parked demand as Closed and leaves no reconnectable handle. The real
    // "revoke lands during live dormancy → providers torn down, parked demand
    // cleared, reconnect refused" path is a named H-drill acceptance item
    // (docs/phase-3-plan.md H). This test is named for the slot semantics it
    // actually drives, not the tombstone control path it does not.
    #[tokio::test]
    async fn dormant_slot_clear_fails_parked_demand_and_leaves_no_handle() {
        let link = PeerLinkHandle::new();
        let gate = link.enter_dormant(Instant::now() + Duration::from_secs(5), 1);
        let parked = tokio::spawn({
            let link = link.clone();
            async move {
                link.send_with_deadline(outbound_catalog(201), Duration::from_secs(2))
                    .await
            }
        });
        wait_for_parked(&gate, 1).await;
        link.clear();
        assert_eq!(parked.await.unwrap(), Err(PeerLinkSendError::Closed));
        assert!(
            link.current().is_none(),
            "clearing the dormant slot must not retain a reconnectable session"
        );
    }

    #[tokio::test]
    async fn recovery_owner_rejects_same_effect_waiter_from_another_peer() {
        let admission_a = PeerAdmission::new();
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 700,
        };
        {
            let mut guard = admission_a.mint_guard(0);
            guard.set_effect(effect.clone());
        }
        let outbound_b = Arc::new(Mutex::new(HashMap::new()));
        let (reply_tx, mut reply_rx) = oneshot::channel();
        outbound_b.lock().await.insert(
            effect.clone(),
            OutboundEffect {
                peer_fp: "peer-b".to_string(),
                reply: reply_tx,
                mutating: true,
            },
        );
        let owner_a = RecoveryOwner {
            peer_fp: "peer-a".to_string(),
            admission: Arc::clone(&admission_a),
            outbound: Arc::clone(&outbound_b),
        };

        // Matching effect IDs cannot cross peer identity when recovery delivers settlement.
        owner_a
            .deliver(&effect, RecoverySettlement::Ambiguous)
            .await;
        assert!(matches!(
            reply_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert!(outbound_b.lock().await.contains_key(&effect));
        assert!(!admission_a.obligations_clear());
        admission_a.resolve_recovery(&effect);
    }

    #[tokio::test]
    async fn recovery_vacuously_resolves_prewrite_guard_without_wire_query() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 900,
        };
        {
            let mut guard = harness.admission.mint_guard(0);
            guard.set_effect(effect);
            // Drop models a panic before the intent write became durable.
        }
        let owner = RecoveryOwner {
            peer_fp: harness.peer_fp.clone(),
            admission: Arc::clone(&harness.admission),
            outbound: Arc::clone(&harness.outbound),
        };
        let permit = RecoveryPermit::acquire(Arc::new(Mutex::new(()))).await;
        assert_eq!(
            reconcile_peer(
                Arc::clone(&harness.store),
                harness.peer_fp.clone(),
                "peer-ledger-epoch".to_string(),
                harness.handle.clone(),
                pending_status_queries(),
                RecoveryContext {
                    owner: Some(owner),
                    admission: Arc::clone(&harness.admission),
                },
                &permit,
            )
            .await,
            ReconcileResult::Complete
        );
        assert!(harness.no_peer_frame_for(Duration::from_millis(100)).await);
        assert!(harness.admission.obligations_clear());
        harness.cleanup();
    }

    #[tokio::test]
    async fn recovery_settles_retained_waiter_without_a_second_store_write() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut recovery_session = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let pump = spawn_status_result_pump(
            recovery_session
                .events
                .take()
                .expect("events not yet taken"),
            Arc::clone(&pending),
        );
        let effect = insert_unsettled_effect(&harness, 77);
        let generation = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let mut guard = harness.admission.mint_guard(generation);
        guard.set_effect(effect.clone());
        assert!(guard.commit_succeeded());
        let (reply_tx, reply_rx) = oneshot::channel();
        harness.outbound.lock().await.insert(
            effect.clone(),
            OutboundEffect {
                peer_fp: harness.peer_fp.clone(),
                reply: reply_tx,
                mutating: true,
            },
        );
        harness.admission.close("test session loss");
        let owner = RecoveryOwner {
            peer_fp: harness.peer_fp.clone(),
            admission: Arc::clone(&harness.admission),
            outbound: Arc::clone(&harness.outbound),
        };
        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            "peer-ledger-epoch".to_string(),
            recovery_session.handle.clone(),
            Arc::clone(&pending),
            Some(owner),
        );
        assert_eq!(
            match recovery_session
                .next_peer_frame(Duration::from_secs(1))
                .await
                .header
            {
                FedHeader::EffectStatus { effect } => effect,
                other => panic!("expected effect_status, got {other:?}"),
            },
            effect
        );
        let body = b"recovered".to_vec();
        let header = effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            "peer-ledger-epoch",
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            false,
            true,
        );
        let frame = encode_frame(&header, &body);
        recovery_session
            .peer_noise
            .send_all(&mut recovery_session.peer_stream, &frame)
            .await
            .unwrap();

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        match reply_rx.await.unwrap() {
            OutboundReply::Recovery(RecoverySettlement::Recorded {
                kind: CallFrameKind::Response,
                body: recovered,
            }) => assert_eq!(recovered, body),
            _ => panic!("expected typed recovery settlement"),
        }
        guard.accept_recovery_settlement();
        assert!(harness.admission.obligations_clear());
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "recorded"
        );
        pump.abort();
        harness.cleanup();
        recovery_session.cleanup();
    }

    #[tokio::test]
    async fn different_epoch_reconnect_settles_prior_rows_ambiguous_before_activation() {
        let same = negotiated_for_incarnation(INC_B);
        assert_eq!(
            dormant_reconnect_recovery_mode("peer-ledger-epoch", &same),
            ActivationRecovery::SynchronousDormant
        );
        let mut bumped = negotiated_for_incarnation("bumped-incarnation");
        bumped.peer_ledger_epoch = "new-peer-ledger-epoch".to_string();
        let mode = dormant_reconnect_recovery_mode("peer-ledger-epoch", &bumped);
        assert_eq!(mode, ActivationRecovery::SynchronousReconnect);

        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let pump = spawn_status_result_pump(
            harness.events.take().expect("events not yet taken"),
            Arc::clone(&pending),
        );
        let effect = insert_unsettled_effect(&harness, 1);
        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            bumped.peer_ledger_epoch.clone(),
            harness.handle.clone(),
            Arc::clone(&pending),
            None,
        );
        let query = harness.next_peer_frame(Duration::from_secs(1)).await;
        assert!(matches!(
            query.header,
            FedHeader::EffectStatus { effect: ref queried } if queried == &effect
        ));
        send_not_found_status_at_epoch(&mut harness, &effect, &bumped.peer_ledger_epoch, true)
            .await;
        assert_eq!(
            timeout(Duration::from_secs(1), recovery)
                .await
                .expect("recovery should finish")
                .unwrap(),
            ReconcileResult::Complete
        );

        // A fresh epoch proves no old execution outcome and must not skip old rows.
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        pump.abort();
        harness.cleanup();
    }

    fn call_body(name: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({ "name": name, "arguments": {} })).unwrap()
    }

    fn management_call_body(method: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({ "method": method, "params": {} })).unwrap()
    }

    fn take_call_surface(
        frame: FedFrame,
    ) -> (EffectRef, CallSurface, Option<bool>, Option<EffectRef>) {
        match frame.header {
            FedHeader::Call {
                effect,
                surface,
                mutating,
                confirmed_watermark,
                ..
            } => (effect, surface, mutating, confirmed_watermark),
            other => panic!("expected call, got {other:?}"),
        }
    }

    fn take_call(frame: FedFrame) -> (EffectRef, Option<bool>, Option<EffectRef>) {
        let (effect, surface, mutating, confirmed_watermark) = take_call_surface(frame);
        assert_eq!(surface, CallSurface::Tool);
        (effect, mutating, confirmed_watermark)
    }

    async fn run_ledgered_error_terminal(
        code: &str,
    ) -> (Harness, EffectRef, subc_client_rs::HandlerOutcome, Vec<u8>) {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let (effect, mutating, _) =
            take_call(harness.next_peer_frame(Duration::from_secs(1)).await);
        assert_eq!(mutating, Some(true));
        let body = serde_json::to_vec(&subc_protocol::ErrorBody {
            code: code.to_string(),
            message: format!("{code} test terminal"),
        })
        .unwrap();
        harness.send_terminal(&effect, "error", body.clone()).await;
        let outcome = timeout(Duration::from_secs(2), task)
            .await
            .expect("ledgered terminal should complete the local call")
            .unwrap();
        (harness, effect, outcome, body)
    }

    #[test]
    fn effect_status_answer_maps_ledger_outcomes_and_body_caps() {
        let dir = temp_dir("effect-status-answer");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-status";
        let recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store.ledger_admit(peer_fp, &recorded, 0, None).unwrap();
        store
            .ledger_record(peer_fp, &recorded, "response", b"recorded-body", 0)
            .unwrap();

        let (header_json, body) = effect_status_answer(&store, peer_fp, &recorded, 100);
        let header = parse_header(&header_json).unwrap();
        assert_eq!(body, b"recorded-body");
        assert!(matches!(
            header,
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Recorded,
                k: Some(CallFrameKind::Response),
                body_omitted: false,
                ledger_complete: true,
                ..
            }
        ));

        let (header_json, body) = effect_status_answer(&store, peer_fp, &recorded, 1);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Recorded,
                body_omitted: true,
                ..
            }
        ));

        let complete_miss = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        let (header_json, body) = effect_status_answer(&store, peer_fp, &complete_miss, 100);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ledger_complete: true,
                ..
            }
        ));

        let orphan = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };
        store.ledger_admit(peer_fp, &orphan, 0, None).unwrap();
        let (header_json, body) = effect_status_answer(&store, peer_fp, &orphan, 100);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ledger_complete: false,
                ..
            }
        ));

        let expired = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 4,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &expired.incarnation,
                &LedgerMeta {
                    expired_floor_seq: Some(expired.seq),
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        let (header_json, body) = effect_status_answer(&store, peer_fp, &expired, 100);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Expired,
                ledger_complete: true,
                ..
            }
        ));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn effect_status_answer_stamps_the_serving_store_epoch() {
        let dir = temp_dir("effect-status-ledger-epoch");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };

        let (header_json, body) = effect_status_answer(&store, "peer-status", &effect, 100);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult { ledger_epoch, .. }
                if ledger_epoch == store.ledger_epoch()
        ));

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn effect_status_blocking_lookup_preserves_frames_and_releases_join_failure_permit() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let recorded = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".to_string(),
            seq: 1,
        };
        let body = (0..4096)
            .map(|offset| ((offset * 19) % 251) as u8)
            .collect::<Vec<_>>();
        harness
            .store
            .ledger_admit(&harness.peer_fp, &recorded, 0, None)
            .unwrap();
        harness
            .store
            .ledger_record(&harness.peer_fp, &recorded, "response", &body, 0)
            .unwrap();
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let limiter = Arc::clone(&session.effect_status_limiter);

        session.on_effect_status(recorded.clone()).await;
        let frame = harness.next_peer_frame(Duration::from_secs(2)).await;
        assert_eq!(frame.body, body);
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusResult {
                effect,
                status: EffectStatusKind::Recorded,
                k: Some(CallFrameKind::Response),
                body_omitted: false,
                ledger_complete: true,
                ..
            } if effect == recorded
        ));
        timeout(Duration::from_secs(1), async {
            loop {
                if limiter.lock().await.outstanding == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("successful lookup must release its effect-status permit");

        session
            .test_effect_status_lookup_panics
            .store(true, Ordering::SeqCst);
        let failed = EffectRef {
            incarnation: recorded.incarnation.clone(),
            seq: 2,
        };
        session.on_effect_status(failed.clone()).await;
        let frame = harness.next_peer_frame(Duration::from_secs(2)).await;
        assert!(frame.body.is_empty());
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusResult {
                effect,
                status: EffectStatusKind::Busy,
                body_omitted: false,
                ledger_complete: true,
                ..
            } if effect == failed
        ));
        timeout(Duration::from_secs(1), async {
            loop {
                if limiter.lock().await.outstanding == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a failed blocking lookup must release its effect-status permit");

        drop(session);
        harness.cleanup();
    }

    #[test]
    fn effect_status_limiter_busy_then_drops_over_rate_queries() {
        let mut limiter = EffectStatusLimiter::new();
        limiter.tokens = 0.0;
        limiter.last_refill = Instant::now();
        assert!(matches!(limiter.admit(), EffectStatusAdmission::Busy));
        assert!(matches!(limiter.admit(), EffectStatusAdmission::Drop));

        limiter.tokens = EFFECT_STATUS_RATE_BURST;
        limiter.rate_limited_once = false;
        limiter.outstanding = EFFECT_STATUS_CONCURRENT_LIMIT;
        assert!(matches!(limiter.admit(), EffectStatusAdmission::Busy));
    }

    #[tokio::test]
    async fn peer_link_handle_dispatch_swaps_live_session() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = first.handler(true, 300_000);

        let first_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let first_frame = first.next_peer_frame(Duration::from_secs(1)).await;
        let (first_effect, _, _) = take_call(first_frame);
        assert!(
            second.no_call_for(Duration::from_millis(100)).await,
            "the second session must not receive traffic before the slot is swapped"
        );
        first_task.abort();
        let _ = first_task.await;
        first.outbound.lock().await.remove(&first_effect);

        first.link_handle.install(second.handle.clone());
        let second_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let second_frame = second.next_peer_frame(Duration::from_secs(1)).await;
        let (second_effect, _, _) = take_call(second_frame);
        assert!(
            first.no_call_for(Duration::from_millis(100)).await,
            "the old session must not receive traffic after the slot is swapped"
        );
        second_task.abort();
        let _ = second_task.await;
        first.outbound.lock().await.remove(&second_effect);

        first.link_handle.clear();
        let outcome = handler
            .handle_request(CancellationToken::new(), call_body("pure"))
            .await;
        match outcome {
            subc_client_rs::HandlerOutcome::Error { code, message } => {
                assert_eq!(code, "fed_partition");
                assert_eq!(message, "session to peer is down");
            }
            other => panic!("cleared peer-link slot must fail as a partition, got {other:?}"),
        }

        first.cleanup();
        second.cleanup();
    }

    fn provider_reconcile_test_module() -> RemoteModule {
        RemoteModule {
            module_id: "registration-race".to_string(),
            module_version: "1".to_string(),
            concurrency: Some(fed_core::catalog::WireConcurrency::Serial),
            tools: vec![fed_core::catalog::RemoteTool {
                name: "read".to_string(),
                description: None,
                execution_mode: WireExecutionMode::Pure,
                schema: serde_json::json!({"type": "object"}),
            }],
            management: None,
        }
    }

    fn provider_catalog_body(modules: Vec<serde_json::Value>) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "modules": modules })).unwrap()
    }

    fn provider_catalog_module(module_id: String, schema: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "module_id": module_id,
            "module_version": "1",
            "concurrency": "serial",
            "tools": [{
                "name": "read",
                "execution_mode": "pure",
                "schema": schema,
            }],
        })
    }

    #[tokio::test]
    async fn catalog_parse_waits_for_a_process_wide_permit() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let body = provider_catalog_body(vec![provider_catalog_module(
            "permit-bound".to_string(),
            serde_json::json!({"type": "object"}),
        )]);

        // Drain every process-wide parse permit. process_catalog must now WAIT
        // (proving the limiter sits on the parse path, not merely constructed):
        // with the permits held, the parse cannot start within the window.
        let held: Vec<_> = (0..CATALOG_PARSE_CONCURRENCY)
            .map(|_| {
                Arc::clone(&link.catalog_parse_permits)
                    .try_acquire_owned()
                    .expect("fresh limiter has all permits available")
            })
            .collect();
        let blocked =
            tokio::time::timeout(Duration::from_millis(200), link.process_catalog(1, &body)).await;
        assert!(
            blocked.is_err(),
            "catalog parse proceeded while every process-wide permit was held"
        );
        assert_eq!(link.provider_registration_attempts(), 0);

        // Releasing the permits unblocks parsing end-to-end.
        drop(held);
        link.process_catalog(1, &body).await.unwrap();
        assert_eq!(link.provider_registration_attempts(), 1);
    }

    #[tokio::test]
    async fn roster_downgrade_latches_before_durable_commit() {
        let (root, shared) = catalog_test_shared("roster-order", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = Arc::new(RendezvousRuntime::new(Arc::clone(&shared), router));
        let peer_public = DeviceKeypair::generate().unwrap().public();
        runtime.add_peer_runtime(
            peer_for_tombstone_test(peer_public),
            PeerOrigin::StaticProfile,
        );
        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let runtime_for_hook = Arc::clone(&runtime);
        shared
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::RosterCommit, move || {
                observed_tx
                    .send(runtime_for_hook.effective_verified(peer_public))
                    .unwrap();
            });

        assert!(
            !runtime
                .apply_roster_change(peer_public, RosterEntry::local(LocalTrust::Revoked, 0))
                .await
        );
        assert_eq!(observed_rx.recv().unwrap(), Some(false));
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    async fn advance_one_roster_retry() {
        // Let a newly spawned retry arm its sleep before moving paused time.
        tokio::task::yield_now().await;
        tokio::time::advance(TOMBSTONE_RETRY_INITIAL).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    fn seed_org_member(shared: &Arc<Shared>, peer: PublicKey, epoch: u64) -> RosterEntry {
        let entry = shared
            .store
            .roster_commit_with_exposure(peer, test_org_member_entry(epoch, 100))
            .unwrap()
            .0;
        shared.roster.publish(peer, entry.clone());
        entry
    }

    #[tokio::test(start_paused = true)]
    async fn stale_roster_retry_cannot_rollback_newer_dissolution_or_publish_side_effects() {
        let (root, shared) = catalog_test_shared("roster-retry-superseded", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        seed_org_member(&shared, peer, 1);
        let mut peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);

        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        let dissolved = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(matches!(
            dissolved.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        ));
        while peer_runtime.control_rx.try_recv().is_ok() {}

        let exposure = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 7,
            authority_generation: 11,
        };
        shared
            .store
            .exposure_record_set_for_test(peer, &exposure)
            .unwrap();
        shared
            .store
            .rdv_record_supersession(peer, 2, "replacement", 9)
            .unwrap();
        router.publish_tombstone(peer, Some(1), "old-enrollment");

        advance_one_roster_retry().await;

        assert_eq!(
            shared.store.roster_entry(peer).unwrap(),
            Some(dissolved.clone())
        );
        assert_eq!(shared.roster.entry(peer), Some(dissolved.clone()));
        let admission_entry = runtime
            .peers
            .lock()
            .unwrap()
            .get(&peer)
            .unwrap()
            .admission
            .roster_entry();
        assert_eq!(admission_entry, Some(dissolved));
        assert_eq!(shared.store.exposure_record(peer).unwrap(), Some(exposure));
        assert!(router.transiently_tombstoned(peer));
        assert!(matches!(
            peer_runtime.control_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());

        assert_eq!(
            runtime
                .ingest_org_grant(
                    peer,
                    "org".into(),
                    "account".into(),
                    3,
                    "grant-3".into(),
                    200,
                )
                .await,
            EpochPushDisposition::Refused
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn roster_retry_recovers_when_predecessor_is_unchanged() {
        let (root, shared) = catalog_test_shared("roster-retry-liveness", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        seed_org_member(&shared, peer, 1);

        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        advance_one_roster_retry().await;

        let recovered = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(recovered.membership_epoch, Some(2));
        assert!(matches!(
            recovered.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        ));
        assert_eq!(shared.roster.entry(peer), Some(recovered));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn newer_failed_roster_transition_runs_after_active_retry() {
        let (root, shared) = catalog_test_shared("roster-retry-follow-up", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        seed_org_member(&shared, peer, 1);

        let store_for_hook = Arc::clone(&shared.store);
        shared
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::RosterCommit, move || {
                store_for_hook.fault_hooks().arm(FaultPoint::RosterCommit)
            });
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );

        advance_one_roster_retry().await;
        advance_one_roster_retry().await;

        let recovered = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(recovered.membership_epoch, Some(3));
        assert!(matches!(
            recovered.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        ));
        assert_eq!(shared.roster.entry(peer), Some(recovered));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn roster_retry_chains_every_transition_from_one_write_outage() {
        let (root, shared) = catalog_test_shared("roster-retry-three-transition-chain", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        let initial = seed_org_member(&shared, peer, 1);

        let store_for_second = Arc::clone(&shared.store);
        let store_for_third = Arc::clone(&shared.store);
        shared
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::RosterCommit, move || {
                store_for_second
                    .fault_hooks()
                    .arm_callback(FaultPoint::RosterCommit, move || {
                        store_for_third.fault_hooks().arm(FaultPoint::RosterCommit)
                    });
            });
        for (new_epoch, reason) in [
            (2, EpochPushReason::Revoked),
            (3, EpochPushReason::Revoked),
            (4, EpochPushReason::OrgDissolved),
        ] {
            assert_eq!(
                runtime
                    .apply_epoch_push(
                        peer,
                        EpochPushClaims {
                            org: "org".into(),
                            account: "account".into(),
                            new_epoch,
                            reason,
                        },
                    )
                    .await,
                EpochPushDisposition::Refused
            );
        }

        {
            let retries = router.inner.roster_retries.lock().unwrap();
            let queued = retries.get(&peer).expect("active retry queue");
            assert_eq!(queued.len(), 2);
            assert!(queued
                .iter()
                .all(|request| request.expected_predecessor.as_ref() == Some(&initial)));
        }

        advance_one_roster_retry().await;
        advance_one_roster_retry().await;
        advance_one_roster_retry().await;

        let recovered = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(recovered.membership_epoch, Some(4));
        assert_eq!(recovered.roster_version, initial.roster_version + 3);
        assert!(matches!(
            recovered.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        ));
        assert_eq!(shared.roster.entry(peer), Some(recovered));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn roster_retry_does_not_chain_a_different_durable_predecessor() {
        let (root, shared) = catalog_test_shared("roster-retry-unrelated-predecessor", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        let initial = seed_org_member(&shared, peer, 1);

        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        let unrelated_predecessor = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_ne!(unrelated_predecessor, initial);

        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 4,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        {
            let retries = router.inner.roster_retries.lock().unwrap();
            let queued = retries.get(&peer).expect("active retry queue");
            assert_eq!(queued.len(), 1);
            assert_eq!(
                queued.front().unwrap().expected_predecessor.as_ref(),
                Some(&unrelated_predecessor)
            );
        }
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 5,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        let unrelated_winner = shared.store.roster_entry(peer).unwrap().unwrap();

        advance_one_roster_retry().await;
        advance_one_roster_retry().await;

        assert_eq!(
            shared.store.roster_entry(peer).unwrap(),
            Some(unrelated_winner.clone())
        );
        assert_eq!(shared.roster.entry(peer), Some(unrelated_winner));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn epoch_push_reason_mapping_and_epoch_fence_are_exhaustive() {
        let (root, shared) = catalog_test_shared("epoch-push-reasons", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let revoked_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    revoked_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct".into(),
                        new_epoch: 4,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(matches!(
            shared
                .store
                .roster_entry(revoked_peer)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        ));
        assert_eq!(
            runtime
                .apply_epoch_push(
                    revoked_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct".into(),
                        new_epoch: 4,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Idempotent
        );
        assert_eq!(
            runtime
                .apply_epoch_push(
                    revoked_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::Compromised,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );

        let compromised_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    compromised_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct-compromised".into(),
                        new_epoch: 5,
                        reason: EpochPushReason::Compromised,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        // Org-scoped: the membership is fenced at Tombstoned severity, and NO
        // device-global tombstone is minted. See
        // `no_epoch_push_reason_mints_a_device_global_tombstone` for why the
        // device half moved to the owning account's lifecycle authority.
        assert!(!shared.store.rdv_is_tombstoned(compromised_peer).unwrap());
        assert!(matches!(
            shared
                .store
                .roster_entry(compromised_peer)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Tombstoned)
        ));

        let dissolved_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    dissolved_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct-2".into(),
                        new_epoch: 8,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            runtime
                .ingest_org_grant(
                    dissolved_peer,
                    "org".into(),
                    "acct-2".into(),
                    8,
                    "grant-8".into(),
                    100,
                )
                .await,
            EpochPushDisposition::Refused
        );
        assert_eq!(
            runtime
                .ingest_org_grant(
                    dissolved_peer,
                    "org".into(),
                    "acct-2".into(),
                    9,
                    "grant-9".into(),
                    100,
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(matches!(
            shared
                .store
                .roster_entry(dissolved_peer)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ));
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    async fn apply_epoch_push_for(
        runtime: &RendezvousRuntime,
        peer: PublicKey,
        account: &str,
        new_epoch: u64,
        reason: EpochPushReason,
    ) -> EpochPushDisposition {
        runtime
            .apply_epoch_push(
                peer,
                EpochPushClaims {
                    org: "org".into(),
                    account: account.into(),
                    new_epoch,
                    reason,
                },
            )
            .await
    }

    fn stored_membership(shared: &Arc<Shared>, peer: PublicKey) -> (Option<u64>, Provenance) {
        let entry = shared.store.roster_entry(peer).unwrap().unwrap();
        (entry.membership_epoch, entry.provenance)
    }

    #[tokio::test]
    async fn epoch_push_severity_is_a_monotone_high_water_mark() {
        let (root, shared) = catalog_test_shared("epoch-push-severity", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        // REQUIRED NEGATIVE: compromised@7 then revoked@8. The weaker later push
        // legitimately advances the epoch (a re-invite inserted a fresh grant row
        // that was then kicked), but it must NOT downgrade the remediation from
        // Tombstoned to Suspended. MUTATION CHECK: replacing the severity maximum
        // in apply_epoch_push with a direct assignment from claims.reason makes
        // this assertion red (membership becomes Suspended).
        let downgraded_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                downgraded_peer,
                "acct",
                7,
                EpochPushReason::Compromised
            )
            .await,
            EpochPushDisposition::Applied
        );
        // Org-scoped, so no device tombstone. The severity high-water mark below
        // is what this test is about, and it lives entirely in the roster.
        assert!(!shared.store.rdv_is_tombstoned(downgraded_peer).unwrap());
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                downgraded_peer,
                "acct",
                8,
                EpochPushReason::Revoked
            )
            .await,
            EpochPushDisposition::Applied
        );
        let (epoch, provenance) = stored_membership(&shared, downgraded_peer);
        assert_eq!(epoch, Some(8), "epoch freshness must still advance");
        assert!(
            matches!(provenance, Provenance::OrgGrant(OrgMembership::Tombstoned)),
            "a weaker later push must not undo the stronger compromise remediation: {provenance:?}"
        );
        assert!(
            !shared.store.rdv_is_tombstoned(downgraded_peer).unwrap(),
            "remediation lands on the membership throughout: the severity ratchet \
             lives in the roster, and no epoch push reaches the device key"
        );

        // Upgrade path: revoked@4 then compromised@5 ratchets up to Tombstoned.
        let upgraded_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                upgraded_peer,
                "acct-up",
                4,
                EpochPushReason::Revoked
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert!(matches!(
            stored_membership(&shared, upgraded_peer).1,
            Provenance::OrgGrant(OrgMembership::Suspended)
        ));
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                upgraded_peer,
                "acct-up",
                5,
                EpochPushReason::Compromised
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            stored_membership(&shared, upgraded_peer),
            (Some(5), Provenance::OrgGrant(OrgMembership::Tombstoned))
        );

        // Terminal: dissolved@6 stays Dissolved against a later compromised@7 and
        // revoked@8; nothing downgrades a dissolution.
        let dissolved_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                dissolved_peer,
                "acct-dis",
                6,
                EpochPushReason::OrgDissolved
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                dissolved_peer,
                "acct-dis",
                7,
                EpochPushReason::Compromised
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                dissolved_peer,
                "acct-dis",
                8,
                EpochPushReason::Revoked
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            stored_membership(&shared, dissolved_peer),
            (Some(8), Provenance::OrgGrant(OrgMembership::Dissolved))
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    /// An org grant may only act WITHIN its own recorded authority domain.
    ///
    /// Fences the authority-domain guard, hardened while no inbound message can
    /// promote a peer to `Member`, so that adding such a message cannot create a
    /// cross-org clear window. The first refusal below is the defect that
    /// prompted the guard: without it, a strictly-newer grant from ANY org
    /// promoted the peer to `Member`, so one org could clear another org's
    /// fence.
    ///
    /// The positive control is not optional. Every refusal here is satisfied by
    /// an implementation that refuses every grant -- which is a total inability
    /// to admit org membership, i.e. an outage wearing the shape of a correct
    /// fence.
    #[tokio::test]
    async fn an_org_grant_acts_only_within_its_recorded_authority_domain() {
        let (root, shared) = catalog_test_shared("org-grant-authority-domain", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        let grant = |peer, org: &str, account: &str, epoch, grant_ref: &str| {
            let runtime = &runtime;
            let (org, account, grant_ref) =
                (org.to_string(), account.to_string(), grant_ref.to_string());
            async move {
                runtime
                    .ingest_org_grant(peer, org, account, epoch, grant_ref, 200)
                    .await
            }
        };

        // No recorded entry: the first signed org grant may be admitted.
        let fresh = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            grant(fresh, "org-a", "acct-a", 5, "grant-5").await,
            EpochPushDisposition::Applied,
            "a peer with no recorded entry may accept its first org grant"
        );

        // THE DEFECT: a strictly-newer grant from a DIFFERENT org must not clear
        // the authority recorded by org A. This returned Applied before the guard.
        assert_eq!(
            grant(fresh, "org-b", "acct-a", 6, "grant-6").await,
            EpochPushDisposition::Refused,
            "a foreign org must not supersede, at a higher epoch or any epoch"
        );

        // Same org, different account: also outside the recorded domain.
        assert_eq!(
            grant(fresh, "org-a", "acct-other", 6, "grant-6").await,
            EpochPushDisposition::Refused,
            "a foreign account must not supersede even within the same org"
        );

        // POSITIVE CONTROL: the recorded domain, strictly newer, still promotes.
        // Without this the three refusals above are satisfied by a build that
        // admits no org grant at all.
        assert_eq!(
            grant(fresh, "org-a", "acct-a", 6, "grant-6").await,
            EpochPushDisposition::Applied,
            "a strictly newer grant within the recorded org/account must promote"
        );
        assert!(matches!(
            shared
                .store
                .roster_entry(fresh)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ));

        // A LOCAL entry is a different authority, not a weaker one. It carries no
        // membership epoch, so before the guard it skipped every epoch branch and
        // fell into the unconditional Member mint -- an org grant silently
        // overwriting locally-paired trust.
        let local = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .roster_commit(local, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        assert_eq!(
            grant(local, "org-a", "acct-a", 9, "grant-9").await,
            EpochPushDisposition::Refused,
            "an org grant must never overwrite local trust, at any epoch"
        );
        assert!(
            matches!(
                shared
                    .store
                    .roster_entry(local)
                    .unwrap()
                    .unwrap()
                    .provenance,
                Provenance::Local(LocalTrust::Verified)
            ),
            "the local entry must be untouched by the refused grant"
        );

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    /// NO epoch push reason mints a device-global tombstone -- `compromised`
    /// lands on the org membership, and its whole effect is that hard fence.
    ///
    /// SCOPE CAVEAT: "lands on the membership" is not yet "org-scoped". The
    /// fence it latches is the process-global `hard_fenced` flag published to
    /// every peer, and it is monotone with no clear path, so it is not
    /// recoverable today. Per-org fencing and recovery are still to come; this
    /// test pins only that the DEVICE key is out of reach.
    ///
    /// This test previously asserted the OPPOSITE (a permanent, unsupersedable
    /// device tombstone) and was correct about T1 mechanics while wrong about
    /// authority. The account service's compromise endpoint authorizes only the
    /// caller as an admin of the org named in the path, so any active admin of
    /// an org can mint `compromised` naming an arbitrary member account, with no
    /// target-side authority. Mapping that to a device tombstone
    /// made an org role sufficient to permanently brick a member's daemon --
    /// including for every other org and for its own owning account.
    ///
    /// The invariant that a genuinely compromised transport key must stay fenced
    /// is unchanged; what changed is WHO may assert it. That authority is the
    /// owning account's device lifecycle (`/v1/device/revoke` -> worker-signed
    /// tombstone -> the `rdv_control.rs` mint site), which this test deliberately
    /// does not touch.
    #[tokio::test]
    async fn no_epoch_push_reason_mints_a_device_global_tombstone() {
        let (root, shared) = catalog_test_shared("epoch-push-no-device-tombstone", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();

        assert_eq!(
            apply_epoch_push_for(&runtime, peer, "acct", 4, EpochPushReason::Revoked).await,
            EpochPushDisposition::Applied
        );
        assert!(
            !shared.store.rdv_is_tombstoned(peer).unwrap(),
            "a revoked push lands on the membership and mints no device tombstone"
        );

        // The correction: `compromised` lands on the membership too. An org admin can mint
        // this for an arbitrary member account with no target-side authority, so
        // a device-global effect here would let an org role brick a member's
        // daemon for every other org and for its own owning account.
        assert_eq!(
            apply_epoch_push_for(&runtime, peer, "acct", 5, EpochPushReason::Compromised).await,
            EpochPushDisposition::Applied
        );
        assert!(
            !shared.store.rdv_is_tombstoned(peer).unwrap(),
            "a compromised push must NOT mint a device-global tombstone -- device \
             revocation is the owning account's lifecycle authority, not an org's"
        );

        // POSITIVE CONTROL, and the half that must not regress: the owning
        // account's device-lifecycle path still tombstones. Without this the
        // assertions above are satisfied by a build that cannot tombstone at all,
        // which would be a silently disabled revocation fence rather than a
        // correctly scoped one.
        runtime
            .apply_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "enrollment-lifecycle".to_string(),
                generation: DecimalString::from(7u64),
                supersession_generation: Some(DecimalString::from(7u64)),
                issued_at_ms: DecimalString::from(1u64),
            })
            .await;
        assert!(
            shared.store.rdv_is_tombstoned(peer).unwrap(),
            "the worker-signed device lifecycle tombstone must still fence the peer"
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn epoch_push_equal_epoch_conflict_keeps_the_stronger_remediation() {
        let (root, shared) = catalog_test_shared("epoch-push-equal-epoch", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        // revoked@9 applied, then compromised@9: a differing reason at the same
        // epoch is producer/conflict evidence. The stronger severity wins, the
        // disposition is non-error (so the control session cannot poison-loop),
        // and the epoch is unchanged.
        let peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            apply_epoch_push_for(&runtime, peer, "acct", 9, EpochPushReason::Revoked).await,
            EpochPushDisposition::Applied
        );
        let upgrade =
            apply_epoch_push_for(&runtime, peer, "acct", 9, EpochPushReason::Compromised).await;
        assert_ne!(
            upgrade,
            EpochPushDisposition::Refused,
            "an equal-epoch stronger reason must not be refused"
        );
        assert_eq!(
            stored_membership(&shared, peer),
            (Some(9), Provenance::OrgGrant(OrgMembership::Tombstoned))
        );

        // A weaker reason at the same epoch is an acknowledged no-op that keeps the
        // stronger remediation: still non-error, still Tombstoned, still epoch 9.
        let keep = apply_epoch_push_for(&runtime, peer, "acct", 9, EpochPushReason::Revoked).await;
        assert_ne!(
            keep,
            EpochPushDisposition::Refused,
            "an equal-epoch weaker reason must not be refused"
        );
        assert_eq!(
            stored_membership(&shared, peer),
            (Some(9), Provenance::OrgGrant(OrgMembership::Tombstoned))
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn epoch_push_does_not_touch_a_local_trust_entry() {
        let (root, shared) = catalog_test_shared("epoch-push-local-trust", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        // A locally-verified peer does not belong to the org an epoch push revokes,
        // so the push (and the severity maximum) must leave local trust untouched
        // rather than leaking into an org downgrade.
        let local_peer = DeviceKeypair::generate().unwrap().public();
        let committed = shared
            .store
            .roster_commit_with_exposure(local_peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap()
            .0;
        shared.roster.publish(local_peer, committed);

        let disposition = apply_epoch_push_for(
            &runtime,
            local_peer,
            "acct",
            5,
            EpochPushReason::Compromised,
        )
        .await;
        assert_ne!(
            disposition,
            EpochPushDisposition::Refused,
            "a misdirected epoch push is acknowledged, not refused"
        );
        assert!(
            matches!(
                stored_membership(&shared, local_peer).1,
                Provenance::Local(LocalTrust::Verified)
            ),
            "local trust must be unaffected by an org epoch push"
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn roster_invalidation_withdraws_cached_providers() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        link.reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
        assert_eq!(harness.admission.provider_count(), 1);

        let revoked = RosterEntry::local(LocalTrust::Revoked, 2);
        harness.admission.publish_roster_downgrade(revoked.clone());
        link.invalidate_roster(revoked).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while harness.admission.provider_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("roster invalidation left a provider generation draining");
        link.with_provider_set(|providers| {
            assert!(!providers.roster.1);
            assert_eq!(providers.roster.0, 2);
            assert!(providers.providers.is_empty());
        });
        harness.cleanup();
    }

    #[tokio::test]
    async fn class_a_rejects_the_whole_catalog_before_provider_mutation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let incumbent = provider_catalog_body(vec![provider_catalog_module(
            "incumbent".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(1, &incumbent).await.unwrap();
        assert_eq!(link.provider_registration_attempts(), 1);

        let oversized = provider_catalog_body(
            (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
                .map(|index| {
                    provider_catalog_module(
                        format!("candidate-{index}"),
                        serde_json::json!({"type": "object"}),
                    )
                })
                .collect(),
        );
        let error = link.process_catalog(1, &oversized).await.unwrap_err();
        assert!(error.contains("modules_per_peer"));
        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(1));
            assert!(providers.providers.contains_key("incumbent"));
            assert_eq!(providers.providers.len(), 1);
        });
        assert_eq!(
            link.provider_registration_attempts(),
            1,
            "a Class A violation must not apply a truncated candidate"
        );
        link.teardown_providers().await;
        harness.cleanup();
    }

    /// fed-wire §8.3 makes `mutating` REQUIRED on every call once effects-v1 is
    /// negotiated, and §10.5 classes a header-schema violation as fail-loud:
    /// `fed_protocol_violation` and close, never a per-call refusal.
    ///
    /// The failure direction is ACCEPTANCE, which is why this is worth a test at
    /// the session layer rather than trusting the field's type. `mutating` is
    /// `Option<bool>` because r3 peers legitimately omit it, so absence is a
    /// SEMANTIC violation that no deserializer can catch. Every downstream
    /// decision matches on `Some(true)`, so an omitted field reads as a PURE
    /// call: a mutating request would bypass the durable ledger entirely — no
    /// intent row, no dedup, no exactly-once — while still executing against
    /// local tools and returning success. Nothing downstream can recover the
    /// distinction, because the wire never carried it.
    ///
    /// The check must live here rather than in the forwarder: only the session
    /// owns the handle that can send `bye` and close. A forwarder-layer refusal
    /// would be the wrong code AND structurally unable to close the session.
    #[tokio::test]
    async fn effects_call_without_mutating_sends_protocol_violation_bye() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let session_task = tokio::spawn(session.run(events));

        // Built as raw header JSON rather than through a typed builder: the
        // point is a wire document with no `mutating` member at all, which a
        // typed builder cannot express without inventing a value.
        let header = serde_json::to_vec(&serde_json::json!({
            "type": "call",
            "effect": {"incarnation": INC_B, "seq": 1},
            "module": "stub",
            "surface": "tool",
            "deadline_ms": 30_000,
        }))
        .unwrap();
        let frame = encode_frame(&header, &call_body("mutate"));
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frame)
            .await
            .unwrap();

        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        assert!(
            matches!(
                frame.header,
                FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation"
            ),
            "an effects-v1 call omitting `mutating` must be a fail-loud protocol \
             violation, not a call that proceeds as pure: {:?}",
            frame.header
        );
        timeout(Duration::from_secs(1), session_task)
            .await
            .expect("the protocol violation did not close the peer session")
            .unwrap();
        harness.cleanup();
    }

    #[tokio::test]
    async fn class_a_catalog_cap_sends_protocol_violation_bye() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let session_task = tokio::spawn(session.run(events));
        let oversized = provider_catalog_body(
            (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
                .map(|index| {
                    provider_catalog_module(
                        format!("candidate-{index}"),
                        serde_json::json!({"type": "object"}),
                    )
                })
                .collect(),
        );
        harness.send_catalog(1, oversized).await;

        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        assert!(matches!(
            frame.header,
            FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation"
        ));
        timeout(Duration::from_secs(1), session_task)
            .await
            .expect("protocol violation did not close the peer session")
            .unwrap();
        harness.cleanup();
    }

    #[tokio::test]
    async fn class_b_refusal_preserves_incumbent_providers() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let incumbent = provider_catalog_body(vec![provider_catalog_module(
            "incumbent".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(1, &incumbent).await.unwrap();
        assert_eq!(harness.health.catalog_module_total(), 1);

        let oversized_manifest = provider_catalog_body(vec![provider_catalog_module(
            "replacement".to_string(),
            serde_json::json!({
                "type": "object",
                "padding": "x".repeat(CLASS_B_MANIFEST_BYTES_PER_PEER),
            }),
        )]);
        link.process_catalog(2, &oversized_manifest).await.unwrap();

        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(1));
            assert!(providers.providers.contains_key("incumbent"));
            assert_eq!(providers.providers.len(), 1);
        });
        assert_eq!(link.provider_registration_attempts(), 1);
        assert_eq!(harness.health.catalog_module_total(), 1);
        let snapshot = harness.health.snapshot();
        let reason = snapshot["peers"]["peer"]["catalog_refusal_reason"]
            .as_str()
            .unwrap();
        assert!(reason.contains("dimension"), "reason was {reason}");
        assert!(reason.contains("translated_manifest_bytes"));
        assert!(reason.contains("observed="));
        assert!(reason.contains("limit=1048576"));
        link.teardown_providers().await;
        harness.cleanup();
    }

    #[test]
    fn class_b_total_cap_preflight_never_evicts_incumbents() {
        let health = Arc::new(HealthState::default());
        for index in 0..8 {
            health
                .reserve_catalog_modules(&format!("incumbent-{index}"), 64)
                .unwrap()
                .commit(64);
        }
        assert_eq!(health.catalog_module_total(), CLASS_B_TOTAL_MODULES);

        assert_eq!(
            health
                .reserve_catalog_modules("candidate", 1)
                .err()
                .unwrap(),
            CatalogCapViolation {
                dimension: "total_modules",
                observed: CLASS_B_TOTAL_MODULES + 1,
                limit: CLASS_B_TOTAL_MODULES,
            }
        );
        assert_eq!(
            health.catalog_module_total(),
            CLASS_B_TOTAL_MODULES,
            "aggregate refusal must preserve every incumbent reservation"
        );
    }

    #[tokio::test]
    async fn cancelled_removed_provider_hands_generation_to_retirement() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let module = provider_reconcile_test_module();
        link.reconcile_providers(1, vec![module.clone()]).await;
        assert_eq!(harness.admission.provider_count(), 1);

        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        link.set_provider_drain_wait(entered_tx, release_rx);
        let removal = tokio::spawn({
            let link = Arc::clone(&link);
            async move { link.reconcile_providers(2, Vec::new()).await }
        });
        entered_rx.await.unwrap();
        removal.abort();
        assert!(removal.await.unwrap_err().is_cancelled());

        tokio::time::timeout(Duration::from_secs(1), async {
            while harness.admission.provider_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled removed generation was not retired");
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Draining),
            0,
            "cancelled removal must leave no draining generation behind"
        );
        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_some());
        link.reconcile_providers(2, vec![module]).await;
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            1,
            "the same-generation replay must activate the replacement"
        );
        link.teardown_providers().await;
        harness.cleanup();
    }

    #[tokio::test]
    async fn cancelled_attached_registration_retires_before_same_generation_replay() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let module = provider_reconcile_test_module();
        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        link.set_provider_attachment_wait(entered_tx, release_rx);
        let first = tokio::spawn({
            let link = Arc::clone(&link);
            let module = module.clone();
            async move { link.reconcile_providers(1, vec![module]).await }
        });
        entered_rx.await.unwrap();
        let generation = harness
            .admission
            .latest_provider_generation()
            .expect("attached registration must have an authority generation");
        let permit = harness
            .admission
            .handler_permit(generation)
            .expect("attached provider must admit a request");
        let force_cancel = permit.force_cancel.clone();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(
            force_cancel.is_cancelled(),
            "cancelled attached registration must force-cancel accepted work"
        );
        drop(permit);
        tokio::time::timeout(Duration::from_secs(1), async {
            while harness.admission.provider_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled attached registration was not retired");
        assert_eq!(
            link.providers
                .lock()
                .expect("provider set lock poisoned")
                .as_ref()
                .expect("provider set must be restored")
                .last_applied_generation,
            None,
            "cancelled reconciliation must not consume the catalog generation"
        );

        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_some());
        link.reconcile_providers(1, vec![module]).await;
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            1,
            "the same-generation replay must activate after attached-work retirement"
        );
        link.teardown_providers().await;
        harness.cleanup();
    }

    #[tokio::test]
    async fn handled_spawn_failure_does_not_consume_catalog_generation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        let module = provider_reconcile_test_module();

        link.reconcile_providers(7, vec![module.clone()]).await;
        assert_eq!(link.provider_registration_attempts(), 1);
        assert_eq!(
            link.providers
                .lock()
                .expect("provider set lock poisoned")
                .as_ref()
                .expect("provider set must remain installed")
                .last_applied_generation,
            None,
            "handled provider registration failure must not consume its snapshot"
        );
        link.reconcile_providers(7, vec![module]).await;
        assert_eq!(
            link.provider_registration_attempts(),
            2,
            "the same catalog generation must retry after a handled spawn failure"
        );
        assert_eq!(harness.admission.provider_count(), 0);
        harness.cleanup();
    }

    #[test]
    fn mixed_module_hash_covers_both_surfaces() {
        fn mixed_module(kind: WireOpKind) -> RemoteModule {
            RemoteModule {
                module_id: "mixed".to_string(),
                module_version: "1".to_string(),
                concurrency: Some(fed_core::catalog::WireConcurrency::Serial),
                tools: vec![fed_core::catalog::RemoteTool {
                    name: "read".to_string(),
                    description: None,
                    execution_mode: WireExecutionMode::Pure,
                    schema: serde_json::json!({"type": "object"}),
                }],
                management: Some(fed_core::catalog::ManagementSurface {
                    operations: vec![fed_core::catalog::ManagementOp {
                        name: "admin.write".to_string(),
                        kind,
                    }],
                    config_schema: serde_json::json!({"type": "object"}),
                }),
            }
        }

        let old = mixed_module(WireOpKind::Query);
        let mut changed_operation = mixed_module(WireOpKind::Mutate);
        let (tool_modes, ops_modes) = provider_modes(&old);
        assert_ne!(
            module_hash(&old),
            module_hash(&changed_operation),
            "a mixed module hash must include management operation kinds"
        );
        assert!(
            !provider_snapshot_unchanged(
                module_hash(&old),
                &tool_modes,
                &ops_modes,
                module_hash(&changed_operation),
                &changed_operation,
            ),
            "a management Query-to-Mutate flip must take provider re-registration"
        );

        changed_operation.management.as_mut().unwrap().config_schema =
            serde_json::json!({"type": "object", "required": ["token"]});
        assert_ne!(
            module_hash(&old),
            module_hash(&changed_operation),
            "a mixed module hash must include the management config schema"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provider_task_termination_and_deferred_replay_are_bounded() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let generation = harness.admission.register_provider();
        assert!(harness.admission.activate_provider(generation));
        struct BlockingDropFuture {
            polled: Option<std::sync::mpsc::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl std::future::Future for BlockingDropFuture {
            type Output = ();

            fn poll(
                mut self: std::pin::Pin<&mut Self>,
                _context: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Self::Output> {
                if let Some(polled) = self.polled.take() {
                    polled.send(()).unwrap();
                }
                std::task::Poll::Pending
            }
        }
        impl Drop for BlockingDropFuture {
            fn drop(&mut self) {
                self.release.recv().unwrap();
            }
        }

        let (polled_tx, polled_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let termination = ProviderTaskTermination {
            admission: Arc::clone(&harness.admission),
            generation,
        };
        let blocked_task = tokio::spawn(ProviderServeTask::new(
            BlockingDropFuture {
                polled: Some(polled_tx),
                release: release_rx,
            },
            termination,
        ));
        tokio::task::spawn_blocking(move || polled_rx.recv().unwrap())
            .await
            .unwrap();
        harness.admission.freeze_provider(generation);
        let started = Instant::now();
        let drained = tokio::time::timeout(
            Duration::from_millis(250),
            drain_provider_generation(
                &harness.admission,
                generation,
                blocked_task,
                started + Duration::from_millis(25),
                Duration::from_millis(25),
            ),
        )
        .await
        .expect("serve-task termination exceeded the freeze-time drain bound");
        assert_eq!(
            drained, None,
            "an unacknowledged serve-task abort must exhaust the bounded drain"
        );
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "serve-task termination must be governed by the freeze-time deadline"
        );

        defer_provider_replacement(Arc::clone(&harness.admission), generation);
        assert!(
            harness.admission.pure_facts().is_some(),
            "deferred replacement must not fence before the old generation is quiescent"
        );
        let premature_generation = harness.admission.register_provider();
        assert!(
            !harness.admission.activate_provider(premature_generation),
            "a premature catalog replay must remain blocked by the draining generation"
        );
        harness.admission.abandon_provider(premature_generation);

        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while harness.admission.pure_facts().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("retirement completion did not re-fence for catalog replay");
        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_some());
        let replay_generation = harness.admission.register_provider();
        assert!(
            harness.admission.activate_provider(replay_generation),
            "post-quiescence catalog replay must activate the replacement"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn provider_drain_force_cancels_accepted_future_before_fresh_activation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.provider_handler(300_000);
        let old_generation = handler.provider_generation;
        let request = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_provider_request(
                        CancellationToken::new(),
                        CallSurfaceKind::Tool,
                        call_body("pure"),
                    )
                    .await
            }
        });
        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, mutating, _) = take_call(frame);
        assert_eq!(mutating, Some(false));
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());

        harness.admission.freeze_provider(old_generation);
        harness.admission.provider_task_terminated(old_generation);
        let fresh_generation = harness.admission.register_provider();
        assert!(
            !harness.admission.activate_provider(fresh_generation),
            "a fresh provider must remain frozen while an old accepted future is live"
        );

        let forced = drain_provider_requests(
            &harness.admission,
            old_generation,
            Instant::now() + Duration::from_millis(25),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(forced, Some(true), "drain expiry must request force-cancel");
        assert_eq!(
            request.await.unwrap(),
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: "re-export provider generation was force-cancelled during drain"
                    .to_string(),
            }
        );
        assert!(
            harness.admission.activate_provider(fresh_generation),
            "fresh activation is allowed only after old-generation quiescence"
        );
        assert!(harness.admission.retire_provider(old_generation));
        harness.cleanup();
    }

    #[tokio::test]
    async fn origin_call_metadata_preserves_legacy_name_and_mutability_classification() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let tool_handler = harness.handler(true, 300_000);
        let management_handler = harness.management_handler(true, 300_000);
        let cases = [
            (
                CallSurfaceKind::Tool,
                br#"{"name":"mutate","arguments":{"nested":[1,2,3]}}"#.as_slice(),
                Some("mutate"),
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"pure","arguments":null}"#.as_slice(),
                Some("pure"),
                false,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"arguments":{"name":"mutate"}}"#.as_slice(),
                None,
                false,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":42,"arguments":[]}"#.as_slice(),
                None,
                false,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"pure","name":"mutate"}"#.as_slice(),
                Some("mutate"),
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"mutate","name":{"nested":"not a string"}}"#.as_slice(),
                None,
                false,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"na\u006de":"mu\u0074ate"}"#.as_slice(),
                Some("mutate"),
                true,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"mutate","arguments":[}"#.as_slice(),
                None,
                false,
            ),
            (
                CallSurfaceKind::Tool,
                br#"{"name":"mutate"} trailing"#.as_slice(),
                None,
                false,
            ),
            (
                CallSurfaceKind::Tool,
                br#"["mutate"]"#.as_slice(),
                None,
                false,
            ),
            (
                CallSurfaceKind::Management,
                br#"{"method":"usage.reset","arguments":{}}"#.as_slice(),
                Some("usage.reset"),
                true,
            ),
            (
                CallSurfaceKind::Management,
                br#"{"method":"usage.get"}"#.as_slice(),
                Some("usage.get"),
                false,
            ),
            (
                CallSurfaceKind::Management,
                br#"{"name":"usage.reset"}"#.as_slice(),
                None,
                false,
            ),
        ];

        for (surface, body, expected_name, expected_mutating) in cases {
            let name_field = match surface {
                CallSurfaceKind::Tool => "name",
                CallSurfaceKind::Management => "method",
            };
            let legacy_name = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|value| {
                    value
                        .get(name_field)
                        .and_then(|name| name.as_str())
                        .map(str::to_string)
                });
            let handler = match surface {
                CallSurfaceKind::Tool => &tool_handler,
                CallSurfaceKind::Management => &management_handler,
            };
            let actual = handler.origin_call_mutability(surface, body);
            assert_eq!(legacy_name.as_deref(), expected_name, "legacy case changed");
            assert_eq!(actual.0, legacy_name, "name parity failed for {body:?}");
            assert_eq!(
                actual.1, expected_mutating,
                "mutability parity failed for {body:?}"
            );
        }
        harness.cleanup();
    }

    #[test]
    fn origin_call_metadata_skips_multi_megabyte_arguments_without_owning_tree() {
        use serde::de::{
            value::{BorrowedStrDeserializer, Error as ValueError},
            Error as _, IntoDeserializer,
        };

        let mut body = br#"{"name":"mutate","arguments":{"blob":""#.to_vec();
        body.extend(std::iter::repeat_n(b'x', 4 * 1024 * 1024));
        body.extend_from_slice(br#""}}"#);
        let metadata = parse_origin_call_metadata(&body, "name");
        assert_eq!(metadata.call_name.as_deref(), Some("mutate"));
        assert_eq!(metadata.owned_name_bytes, "mutate".len());
        assert_eq!(metadata.ignored_top_level_values, 1);

        struct IgnoredOnly;

        impl<'de> Deserializer<'de> for IgnoredOnly {
            type Error = ValueError;

            fn deserialize_any<V>(self, _visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                Err(ValueError::custom(
                    "unknown argument was deserialized instead of ignored",
                ))
            }

            fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                visitor.visit_unit()
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier
            }
        }

        struct MetadataProbeMap {
            next: usize,
        }

        impl<'de> MapAccess<'de> for MetadataProbeMap {
            type Error = ValueError;

            fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
            where
                K: DeserializeSeed<'de>,
            {
                let key = match self.next {
                    0 => "name",
                    1 => "arguments",
                    _ => return Ok(None),
                };
                seed.deserialize(BorrowedStrDeserializer::new(key))
                    .map(Some)
            }

            fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
            where
                V: DeserializeSeed<'de>,
            {
                match self.next {
                    0 => {
                        self.next += 1;
                        seed.deserialize("mutate".into_deserializer())
                    }
                    1 => {
                        self.next += 1;
                        seed.deserialize(IgnoredOnly)
                    }
                    _ => unreachable!("value requested without a key"),
                }
            }
        }

        let probed = OriginCallMetadataVisitor { name_field: "name" }
            .visit_map(MetadataProbeMap { next: 0 })
            .expect("unknown argument must use IgnoredAny");
        assert_eq!(probed.call_name.as_deref(), Some("mutate"));
        assert_eq!(probed.ignored_top_level_values, 1);
    }

    #[tokio::test]
    async fn over_cap_origin_body_is_rejected_before_metadata_decode() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.provider_handler(300_000);
        let before = handler.metadata_parse_count.load(Ordering::Relaxed);
        let body = vec![b'x'; DEFAULT_MAX_BODY_BYTES as usize + 1];

        let outcome = handler
            .handle_provider_request(CancellationToken::new(), CallSurfaceKind::Tool, body)
            .await;

        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. }
                if code == "fed_body_too_large"
        ));
        assert_eq!(
            handler.metadata_parse_count.load(Ordering::Relaxed),
            before,
            "over-cap request reached metadata decoding"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn pure_effects_call_skips_send_log_and_marks_wire_non_mutating() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });

        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, mutating, watermark) = take_call(frame);
        assert_eq!(mutating, Some(false));
        assert_eq!(watermark, None);
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());

        harness
            .send_terminal(&effect, "response", b"pure-ok".to_vec())
            .await;
        assert_eq!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"pure-ok".to_vec())
        );
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());
        harness.cleanup();
    }

    #[tokio::test]
    async fn mixed_provider_demuxes_each_bound_channel_to_its_surface() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let mut handler = harness.provider_handler(300_000);
        Arc::get_mut(&mut handler)
            .expect("new mixed handler has one owner")
            .ops_modes
            .insert("usage.get".to_string(), WireOpKind::Query);
        handler
            .bind_surface(
                11,
                &subc_protocol::RouteTarget::ToolProvider {
                    module_id: "fed:peer:remote".to_string(),
                },
            )
            .unwrap();
        handler
            .bind_surface(
                12,
                &subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "fed:peer:remote".to_string(),
                },
            )
            .unwrap();

        let tool_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(11, CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let management_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(
                        12,
                        CancellationToken::new(),
                        management_call_body("usage.get"),
                    )
                    .await
            }
        });

        let mut saw_tool = false;
        let mut saw_management = false;
        for _ in 0..2 {
            let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
            let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
            let (effect, surface, mutating, watermark) = take_call_surface(frame);
            assert_eq!(mutating, Some(false));
            assert_eq!(watermark, None);
            match surface {
                CallSurface::Tool => {
                    saw_tool = true;
                    assert_eq!(body["name"], "pure");
                }
                CallSurface::Management => {
                    saw_management = true;
                    assert_eq!(body["method"], "usage.get");
                }
                CallSurface::Unknown(raw) => panic!("unexpected surface {raw}"),
            }
            harness
                .send_terminal(&effect, "response", b"ok".to_vec())
                .await;
        }
        assert!(saw_tool && saw_management);
        assert_eq!(
            tool_task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec())
        );
        assert_eq!(
            management_task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"ok".to_vec())
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn mixed_provider_ledgers_mutations_on_both_bound_surfaces() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let mut handler = harness.provider_handler(300_000);
        Arc::get_mut(&mut handler)
            .expect("new mixed handler has one owner")
            .ops_modes
            .insert("usage.reset".to_string(), WireOpKind::Mutate);
        handler
            .bind_surface(
                21,
                &subc_protocol::RouteTarget::ToolProvider {
                    module_id: "fed:peer:remote".to_string(),
                },
            )
            .unwrap();
        handler
            .bind_surface(
                22,
                &subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "fed:peer:remote".to_string(),
                },
            )
            .unwrap();

        let tool_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(21, CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let tool_frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (tool_effect, tool_surface, tool_mutating, _) = take_call_surface(tool_frame);
        assert_eq!(tool_surface, CallSurface::Tool);
        assert_eq!(tool_mutating, Some(true));
        harness
            .send_terminal(&tool_effect, "response", b"tool-ok".to_vec())
            .await;
        assert_eq!(
            tool_task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"tool-ok".to_vec())
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&tool_effect)
                .unwrap()
                .unwrap()
                .state,
            "recorded"
        );

        let management_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_bound_request(
                        22,
                        CancellationToken::new(),
                        management_call_body("usage.reset"),
                    )
                    .await
            }
        });
        let management_frame = loop {
            let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
            if matches!(frame.header, FedHeader::Call { .. }) {
                break frame;
            }
        };
        let (management_effect, management_surface, management_mutating, watermark) =
            take_call_surface(management_frame);
        assert_eq!(management_surface, CallSurface::Management);
        assert_eq!(management_mutating, Some(true));
        assert_eq!(watermark, Some(tool_effect));
        harness
            .send_terminal(&management_effect, "response", b"management-ok".to_vec())
            .await;
        assert_eq!(
            management_task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"management-ok".to_vec())
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&management_effect)
                .unwrap()
                .unwrap()
                .state,
            "recorded"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn management_query_call_skips_send_log_and_uses_management_surface() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.management_handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), management_call_body("usage.get"))
                    .await
            }
        });

        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, surface, mutating, watermark) = take_call_surface(frame);
        assert_eq!(surface, CallSurface::Management);
        assert_eq!(mutating, Some(false));
        assert_eq!(watermark, None);
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());

        harness
            .send_terminal(&effect, "response", b"usage-ok".to_vec())
            .await;
        assert_eq!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"usage-ok".to_vec())
        );
        assert!(harness.store.send_log_get(&effect).unwrap().is_none());
        harness.cleanup();
    }

    #[tokio::test]
    async fn management_mutation_without_effects_is_local_error_with_zero_wire_and_zero_rows() {
        let mut harness = Harness::new(&[]).await;
        let handler = harness.management_handler(false, 300_000);
        let outcome = handler
            .handle_request(
                CancellationToken::new(),
                management_call_body("usage.reset"),
            )
            .await;
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_effects_unsupported"
        ));
        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        assert!(harness.store.send_log_unsettled().unwrap().is_empty());
        harness.cleanup();
    }

    #[tokio::test]
    async fn mutating_without_effects_is_local_error_with_zero_wire_and_zero_rows() {
        let mut harness = Harness::new(&[]).await;
        let handler = harness.handler(false, 300_000);
        let outcome = handler
            .handle_request(CancellationToken::new(), call_body("mutate"))
            .await;
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_effects_unsupported"
        ));
        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        assert!(harness.store.send_log_unsettled().unwrap().is_empty());
        harness.cleanup();
    }

    #[tokio::test]
    async fn mutating_intent_hook_panics_before_wire_bytes() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        harness
            .store
            .fault_hooks()
            .arm(FaultPoint::AfterIntentFsyncBeforeSend);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });

        let err = task.await.unwrap_err();
        assert!(err.is_panic());
        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        let rows = harness.store.send_log_unsettled().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "intent");
        harness.cleanup();
    }

    #[tokio::test]
    async fn ledger_full_terminal_settles_not_sent_and_advances_watermark() {
        let mut origin = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = origin.spawn_origin_pump();
        let handler = origin.handler(true, 300_000);
        let request = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let mut inbound = origin.next_peer_frame(Duration::from_secs(1)).await;
        let effect = match &inbound.header {
            FedHeader::Call { effect, .. } => effect.clone(),
            other => panic!("expected call, got {other:?}"),
        };
        let fallback_watermark = EffectRef {
            incarnation: effect.incarnation.clone(),
            seq: effect.seq,
        };
        match &mut inbound.header {
            FedHeader::Call {
                confirmed_watermark,
                ..
            } => *confirmed_watermark = Some(fallback_watermark.clone()),
            _ => unreachable!(),
        }

        let mut serving = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, forwarder, retention, mut terminals) = serving_path(&mut serving);
        let quota = session.peer().max_ledger_bytes_per_peer;
        let filler = EffectRef {
            incarnation: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee".to_string(),
            seq: 1,
        };
        serving
            .store
            .ledger_admit_reserved(&serving.peer_fp, &filler, quota, 0, None)
            .unwrap();
        assert_eq!(
            serving
                .store
                .ledger_usage(&serving.peer_fp)
                .unwrap()
                .settled_bytes,
            0,
            "quota must be full from prospective reservations rather than stored bodies"
        );

        session.on_frame(inbound, &forwarder, &retention).await;
        let refusal = timeout(Duration::from_secs(1), terminals.recv())
            .await
            .expect("serving refusal timed out")
            .expect("serving terminal channel closed");
        assert_eq!(refusal.kind, "error");
        let refusal_body: subc_protocol::ErrorBody = serde_json::from_slice(&refusal.body).unwrap();
        assert_eq!(refusal_body.code, "fed_ledger_full");
        assert_eq!(forwarder.in_flight().await, 0);
        let serving_health = serving.health.snapshot();
        let capacity = &serving_health["peers"]["peer"]["ledger_capacity"];
        assert_eq!(capacity["reservation_full_observed"], true);
        assert!(capacity["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning == "observed_reservation_pressure_below_execution_target"));
        assert_eq!(
            serving
                .store
                .ledger_lookup(&serving.peer_fp, &effect)
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            },
            "prospective quota refusal must not insert a serving row"
        );
        assert_eq!(
            serving
                .store
                .ledger_meta_get(&serving.peer_fp, &fallback_watermark.incarnation)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(fallback_watermark.seq),
            "the read-first refusal fallback must preserve the origin watermark"
        );

        origin
            .send_terminal(&effect, refusal.kind, refusal.body)
            .await;
        let outcome = timeout(Duration::from_secs(2), request)
            .await
            .expect("ledger-full terminal should complete the origin call")
            .unwrap();
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_ledger_full"
        ));
        let row = origin.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "not_sent");
        assert_eq!(row.outcome_kind, None);
        assert_eq!(row.outcome_body, None);
        assert_eq!(
            origin
                .store
                .send_log_settled_watermark(&origin.peer_fp)
                .unwrap(),
            Some(effect.clone())
        );
        assert!(origin.admission.obligations_clear());

        origin
            .wait_for_peer_watermark(&effect, Duration::from_secs(2))
            .await;
        forwarder.shutdown();
        drop(retention);
        drop(forwarder);
        serving.cleanup();
        origin.cleanup();
    }

    #[tokio::test]
    async fn proof_of_nonexecution_terminals_settle_not_sent() {
        for code in [
            "fed_not_exposed",
            "fed_busy",
            "fed_duplicate_effect",
            "fed_internal",
        ] {
            let (harness, effect, outcome, _) = run_ledgered_error_terminal(code).await;
            assert!(matches!(
                outcome,
                subc_client_rs::HandlerOutcome::Error { code: ref outcome_code, .. }
                    if outcome_code == code
            ));
            let row = harness.store.send_log_get(&effect).unwrap().unwrap();
            assert_eq!(row.state, "not_sent", "wrong disposition for {code}");
            assert_eq!(row.outcome_kind, None);
            assert_eq!(row.outcome_body, None);
            assert!(harness.admission.obligations_clear());
            harness.cleanup();
        }
    }

    /// The suspended terminal is ambiguous BY BOTH ROUTES.
    ///
    /// Effect-collapse found this arm surviving: rewriting it to `NotSent` left
    /// the whole suite green. It is not a hole -- `nonsettling_terminal` lists
    /// the same code and returns from `settle_terminal` before the disposition
    /// is consulted -- but the two lists are maintained separately, and if the
    /// code were ever dropped from the advisory list this arm becomes the only
    /// thing standing between a possibly-executed mutation and a `not_sent`
    /// settlement, which is the double-execution direction.
    ///
    /// So this pins BOTH: the advisory list still claims it, and the classifier
    /// still answers Ambiguous if it ever stops claiming it.
    #[test]
    fn suspended_terminal_is_ambiguous_by_both_routes() {
        let effect = EffectRef {
            incarnation: "6f2c1d90-4b7a-4c1e-9f83-2a5d7e0c1b64".to_string(),
            seq: 7,
        };
        let terminal = OutboundTerminal {
            kind: CallFrameKind::Error,
            body: serde_json::to_vec(&subc_protocol::ErrorBody {
                code: fed_core::rdv::FED_SUSPENDED_TERMINAL.to_string(),
                message: "peer suspended".to_string(),
            })
            .unwrap(),
            body_omitted: false,
        };

        // Route 1: the advisory list, which is what production reaches first.
        assert!(
            ReexportHandler::nonsettling_terminal(&terminal).is_some(),
            "a suspended terminal must be treated as a non-settling advisory, so \
             settle_terminal fences the generation and hands off to recovery"
        );

        // Route 2: the classifier itself, which must independently refuse to
        // call it not-sent.
        assert_eq!(
            ReexportHandler::ledgered_terminal_disposition(&effect, &terminal),
            LedgeredTerminalDisposition::Ambiguous,
            "a suspended terminal must never settle as not_sent: the peer may have \
             executed the mutation before suspending"
        );

        // Control: a code on neither list settles normally, so neither assertion
        // above is satisfied by a classifier that answers Ambiguous to everything.
        let tool_error = OutboundTerminal {
            kind: CallFrameKind::Error,
            body: serde_json::to_vec(&subc_protocol::ErrorBody {
                code: "tool_specific_failure".to_string(),
                message: "the tool refused".to_string(),
            })
            .unwrap(),
            body_omitted: false,
        };
        assert!(ReexportHandler::nonsettling_terminal(&tool_error).is_none());
        assert_eq!(
            ReexportHandler::ledgered_terminal_disposition(&effect, &tool_error),
            LedgeredTerminalDisposition::Recorded
        );
    }

    #[test]
    fn duplicate_effect_terminal_is_proven_not_sent() {
        let effect = EffectRef {
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 1,
        };
        let terminal = OutboundTerminal {
            kind: CallFrameKind::Error,
            body: serde_json::to_vec(&subc_protocol::ErrorBody {
                code: "fed_duplicate_effect".to_string(),
                message: "effect id already used".to_string(),
            })
            .unwrap(),
            body_omitted: false,
        };

        assert_eq!(
            ReexportHandler::ledgered_terminal_disposition(&effect, &terminal),
            LedgeredTerminalDisposition::NotSent
        );
    }

    #[tokio::test]
    async fn fenced_and_expired_terminals_settle_ambiguous() {
        for code in ["fed_seq_fenced", "fed_outcome_expired"] {
            let (harness, effect, outcome, _) = run_ledgered_error_terminal(code).await;
            assert!(matches!(
                outcome,
                subc_client_rs::HandlerOutcome::Error { code: ref outcome_code, .. }
                    if outcome_code == code
            ));
            let row = harness.store.send_log_get(&effect).unwrap().unwrap();
            assert_eq!(row.state, "ambiguous", "wrong disposition for {code}");
            assert_eq!(row.outcome_kind, None);
            assert_eq!(row.outcome_body, None);
            assert!(harness.admission.obligations_clear());
            harness.cleanup();
        }
    }

    #[tokio::test]
    async fn unknown_federation_error_terminal_fails_toward_ambiguous() {
        let (harness, effect, outcome, _) = run_ledgered_error_terminal("fed_future_code").await;
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_future_code"
        ));
        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "ambiguous");
        assert_eq!(row.outcome_kind, None);
        assert_eq!(row.outcome_body, None);
        assert!(harness.admission.obligations_clear());
        harness.cleanup();
    }

    #[tokio::test]
    async fn body_cap_substitution_and_module_errors_stay_recorded() {
        for code in ["fed_body_too_large", "tool_failed"] {
            let (harness, effect, outcome, body) = run_ledgered_error_terminal(code).await;
            assert!(matches!(
                outcome,
                subc_client_rs::HandlerOutcome::Error { code: ref outcome_code, .. }
                    if outcome_code == code
            ));
            let row = harness.store.send_log_get(&effect).unwrap().unwrap();
            assert_eq!(row.state, "recorded", "wrong disposition for {code}");
            assert_eq!(row.outcome_kind.as_deref(), Some("error"));
            assert_eq!(row.outcome_body.as_deref(), Some(body.as_slice()));
            assert!(harness.admission.obligations_clear());
            harness.cleanup();
        }
    }

    #[tokio::test]
    async fn control_advisories_remain_unsettled_for_reconciliation() {
        for code in [
            "fed_deadline",
            "fed_cancelled",
            "fed_shutdown",
            "fed_dispatch_ambiguous",
        ] {
            let (harness, effect, outcome, _) = run_ledgered_error_terminal(code).await;
            assert!(matches!(
                outcome,
                subc_client_rs::HandlerOutcome::Error { code: ref outcome_code, .. }
                    if outcome_code == code
            ));
            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                "intent",
                "advisory {code} must remain unsettled"
            );
            assert!(matches!(
                harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned")
                    .gate,
                MutationGateState::Closed(_)
            ));
            harness.cleanup();
        }
    }

    #[tokio::test]
    async fn no_swap_mutation_transmits_once_and_settles() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });

        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, mutating, watermark) = take_call(frame);
        assert_eq!(mutating, Some(true));
        assert_eq!(watermark, None);
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert!(
            harness.no_peer_frame_for(Duration::from_millis(100)).await,
            "a no-swap mutation must transmit exactly one CALL frame"
        );

        harness
            .send_terminal(&effect, "response", b"mutated".to_vec())
            .await;
        assert_eq!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"mutated".to_vec())
        );
        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "recorded");
        assert_eq!(row.outcome_kind.as_deref(), Some("response"));
        assert_eq!(row.outcome_body.as_deref(), Some(&b"mutated"[..]));

        harness
            .wait_for_peer_watermark(&effect, Duration::from_secs(2))
            .await;
        harness.cleanup();
    }

    #[tokio::test]
    async fn mutating_origin_call_uses_two_send_log_commits() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let commits_before = harness.store.durable_transaction_commit_count();
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });

        let (effect, _, _) = take_call(harness.next_peer_frame(Duration::from_secs(1)).await);
        harness
            .send_terminal(&effect, "response", b"mutated".to_vec())
            .await;
        assert!(matches!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(body) if body == b"mutated"
        ));
        assert_eq!(
            harness.store.durable_transaction_commit_count() - commits_before,
            2,
            "a mutation must commit only intent and settlement"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn external_close_then_late_terminal_disarms_real_settlement_path() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let admission = Arc::clone(&harness.admission);
        harness.store.fault_hooks().arm_callback(
            FaultPoint::AfterTerminalReceivedBeforeOriginSettle,
            move || admission.close("test external close before late settlement"),
        );
        let handler = harness.handler(true, 30_000);
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let call = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, _, _) = take_call(call);
        harness
            .send_terminal(&effect, "response", b"late-response".to_vec())
            .await;

        // A late real terminal after external close must settle once without resurrecting ownership.
        assert!(matches!(
            task.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(body) if body == b"late-response"
        ));
        assert!(harness.admission.obligations_clear());
        assert!(harness.admission.recovery_effects().is_empty());
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "recorded"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn control_terminal_fences_generation_without_settling_the_intent() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.handler(true, 500);
        let pump = harness.spawn_origin_pump();
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let (effect, _, _) = take_call(harness.next_peer_frame(Duration::from_secs(2)).await);
        let body = serde_json::to_vec(&subc_protocol::ErrorBody {
            code: "fed_deadline".to_string(),
            message: "serving deadline cannot prove non-execution".to_string(),
        })
        .unwrap();
        harness.send_terminal(&effect, "error", body).await;

        let outcome = timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            outcome,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_deadline"
        ));
        // Control terminals are ambiguity signals: they fence and preserve recovery state.
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert!(matches!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .gate,
            MutationGateState::Closed(_)
        ));
        pump.abort();
        harness.cleanup();
    }

    #[tokio::test]
    async fn terminal_before_settle_hook_prevents_local_reply() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, _, _) = take_call(frame);

        harness
            .store
            .fault_hooks()
            .arm(FaultPoint::AfterTerminalBeforeSettle);
        harness
            .send_terminal(&effect, "response", b"mutated".to_vec())
            .await;
        let err = task.await.unwrap_err();
        assert!(err.is_panic());
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn mutating_lane_holds_second_send_until_first_terminal() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let first = tokio::spawn({
            let handler = Arc::clone(&handler);
            let barrier = Arc::clone(&barrier);
            async move {
                barrier.wait().await;
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let second = tokio::spawn({
            let handler = Arc::clone(&handler);
            let barrier = Arc::clone(&barrier);
            async move {
                barrier.wait().await;
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        barrier.wait().await;

        let first_frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (first_effect, _, _) = take_call(first_frame);
        let mut arrived_seqs = vec![first_effect.seq];
        assert!(harness.no_peer_frame_for(Duration::from_millis(100)).await);

        harness
            .send_terminal(&first_effect, "response", b"one".to_vec())
            .await;
        let second_frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (second_effect, _, _) = take_call(second_frame);
        arrived_seqs.push(second_effect.seq);
        let mut sorted = arrived_seqs.clone();
        sorted.sort_unstable();
        assert_eq!(
            arrived_seqs, sorted,
            "mutating calls arrived out of seq order"
        );
        harness
            .send_terminal(&second_effect, "response", b"two".to_vec())
            .await;

        let mut outcomes = vec![first.await.unwrap(), second.await.unwrap()];
        outcomes.sort_by_key(|outcome| match outcome {
            subc_client_rs::HandlerOutcome::Response(bytes) => bytes.clone(),
            other => panic!("unexpected outcome: {other:?}"),
        });
        assert_eq!(
            outcomes,
            vec![
                subc_client_rs::HandlerOutcome::Response(b"one".to_vec()),
                subc_client_rs::HandlerOutcome::Response(b"two".to_vec()),
            ]
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn pure_calls_bypass_mutating_lane_and_can_both_be_in_flight() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let first = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let second = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });

        let first_frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (first_effect, first_mutating, _) = take_call(first_frame);
        let second_frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (second_effect, second_mutating, _) = take_call(second_frame);
        assert_eq!(first_mutating, Some(false));
        assert_eq!(second_mutating, Some(false));

        harness
            .send_terminal(&first_effect, "response", b"one".to_vec())
            .await;
        harness
            .send_terminal(&second_effect, "response", b"two".to_vec())
            .await;
        let mut outcomes = vec![first.await.unwrap(), second.await.unwrap()];
        outcomes.sort_by_key(|outcome| match outcome {
            subc_client_rs::HandlerOutcome::Response(bytes) => bytes.clone(),
            other => panic!("unexpected outcome: {other:?}"),
        });
        assert_eq!(
            outcomes,
            vec![
                subc_client_rs::HandlerOutcome::Response(b"one".to_vec()),
                subc_client_rs::HandlerOutcome::Response(b"two".to_vec()),
            ]
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn ambiguity_deadline_returns_effect_suffix_and_leaves_row_unsettled() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 1);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let frame = harness.next_peer_frame(Duration::from_secs(1)).await;
        let (effect, _, _) = take_call(frame);

        let outcome = timeout(Duration::from_secs(6), task)
            .await
            .expect("deadline backstop should fire")
            .unwrap();
        match outcome {
            subc_client_rs::HandlerOutcome::Error { code, message } => {
                assert_eq!(code, "fed_deadline");
                assert!(
                    message.contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
                    "message lacked effect suffix: {message}"
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        // Local timeout is safe only because it synchronously fences the exact session and gate.
        assert!(harness.handle.send(outbound_catalog(123)).await.is_err());
        assert!(matches!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .gate,
            MutationGateState::Closed(_)
        ));
        let parked = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        assert!(harness.no_call_for(Duration::from_millis(100)).await);
        parked.abort();
        harness.cleanup();
    }

    fn test_org_member_entry(epoch: u64, anchor_ms: u64) -> RosterEntry {
        RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 1,
            device_epoch: 0,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(epoch),
            grant_ref: Some(format!("grant-{epoch}")),
            session_assertion_anchor_ms: Some(anchor_ms),
            reenrollment_enrollment_id: None,
            resync_required: false,
        }
    }

    #[tokio::test]
    async fn dial_initiation_refuses_suspended_peer_before_socket_open() {
        let store =
            Arc::new(FedStore::open(&descriptor(&temp_dir("suspended-dial-store"))).unwrap());
        let admission = PeerAdmission::new();
        admission.publish_roster_entry(test_org_member_entry(1, unix_now_ms()));
        admission.publish_roster_downgrade(RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Suspended),
            ..test_org_member_entry(1, unix_now_ms())
        });
        let candidate = DirectCandidate {
            kind: DirectCandidateKind::StaticProfile,
            provenance: None,
            addr: Some("127.0.0.1:1".into()),
            source: CandidateSource::StaticProfile,
        };
        let result = ConnectionManager::dial_candidates_with(
            Arc::new(DeviceKeypair::generate().unwrap()),
            Arc::clone(&store),
            DeviceKeypair::generate().unwrap().public(),
            "suspended".into(),
            &[candidate],
            None,
            admission,
        )
        .await;
        assert!(result.is_none(), "suspended dial must not open a socket");
    }

    #[tokio::test]
    async fn stale_org_assertion_refuses_new_session_at_boundary_six() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let generation = harness.admission.state.lock().unwrap().session_generation;
        harness
            .admission
            .publish_roster_entry(test_org_member_entry(1, 10));
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(!harness.admission.final_install(
            generation,
            &harness.link_handle,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));
        harness.cleanup();
    }

    #[tokio::test]
    async fn final_install_rechecks_suspended_membership_under_authority_lock() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let generation = harness.admission.state.lock().unwrap().session_generation;
        harness.admission.publish_roster_downgrade(RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Suspended),
            ..test_org_member_entry(1, unix_now_ms())
        });
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(!harness.admission.final_install(
            generation,
            &harness.link_handle,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));
        harness.cleanup();
    }

    #[tokio::test]
    async fn final_install_refuses_org_grant_without_transport_predicate() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let generation = harness.admission.state.lock().unwrap().session_generation;
        harness
            .admission
            .publish_roster_entry(test_org_member_entry(1, unix_now_ms()));
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        let installs_before = harness.link_handle.install_count();
        assert!(
            !harness.admission.final_install(
                generation,
                &harness.link_handle,
                &budget,
                DEFAULT_MAX_IN_FLIGHT as usize,
            ),
            "an OrgGrant session must not install before the transport predicate result is held"
        );
        assert_eq!(harness.link_handle.install_count(), installs_before);
        harness.cleanup();
    }

    #[tokio::test]
    async fn dormant_promotion_rechecks_suspended_membership_before_prepare() {
        let (root, shared) = catalog_test_shared("dormant-suspended-boundary", Vec::new());
        let mut manager = registry_test_manager(Arc::clone(&shared));
        manager
            .runtime
            .admission
            .publish_roster_entry(test_org_member_entry(1, unix_now_ms()));
        manager
            .runtime
            .admission
            .publish_roster_downgrade(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                ..test_org_member_entry(1, unix_now_ms())
            });
        let deadline = Instant::now() + Duration::from_secs(1);
        let demand_gate = manager.link.enter_dormant(deadline, 1);
        let dormant = DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: NegotiatedSession {
                version: 1,
                peer_max_body_bytes: 1024,
                peer_max_in_flight: 1,
                peer_keepalive_interval_ms: 1000,
                peer_incarnation: INC_B.into(),
                peer_ledger_epoch: "1".into(),
                peer_features: vec![FEATURE_EFFECTS_V1.into()],
                peer_connection_attempt_id: None,
            },
            demand_gate,
        };
        let transition = manager.run_dormant_turn(dormant).await;
        assert!(matches!(transition, DormantTransition::Remain(_)));
        assert!(manager.runtime.admission.membership_refused());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn relay_redemption_gate_refuses_ticket_after_suspension() {
        let (root, shared) = catalog_test_shared("relay-suspended-boundary", Vec::new());
        let manager = registry_test_manager(Arc::clone(&shared));
        manager
            .runtime
            .admission
            .publish_roster_entry(test_org_member_entry(1, unix_now_ms()));
        manager
            .runtime
            .admission
            .publish_roster_downgrade(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                ..test_org_member_entry(1, unix_now_ms())
            });
        assert!(!manager.runtime.admission.new_session_allowed());
        // admit_prepared's redemption check uses this authority predicate;
        // a pre-suspension ticket therefore cannot reach relay websocket setup.
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn grace_sweep_drains_expired_org_grant_but_keeps_fresh_anchor() {
        let (root, shared) = catalog_test_shared("grace-sweep", Vec::new());
        let runtime = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        let expired = DeviceKeypair::generate().unwrap().public();
        let fresh = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .roster_commit(expired, test_org_member_entry(1, 10))
            .unwrap();
        shared
            .store
            .roster_commit(fresh, test_org_member_entry(1, unix_now_ms()))
            .unwrap();
        runtime
            .sweep_assertion_grace(
                10 + fed_core::rdv::ASSERTION_TTL_MS + fed_core::rdv::ASSERTION_GRACE_MS + 1,
            )
            .await;
        assert!(matches!(
            shared
                .store
                .roster_entry(expired)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        ));
        assert!(matches!(
            shared
                .store
                .roster_entry(fresh)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn grace_sweep_cas_does_not_rollback_newer_epoch_push() {
        let (root, shared) = catalog_test_shared("grace-cas-epoch-push", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let now = predecessor.session_assertion_anchor_ms.unwrap()
            + fed_core::rdv::ASSERTION_TTL_MS
            + fed_core::rdv::ASSERTION_GRACE_MS
            + 1;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        runtime.set_before_grace_cas_wait(entered_tx, release_rx);
        let sweep_runtime = runtime.clone();
        let sweep = tokio::spawn(async move { sweep_runtime.sweep_assertion_grace(now).await });
        entered_rx.await.unwrap();

        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        release_tx.send(()).unwrap();
        sweep.await.unwrap();

        let winner = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        );
        assert_eq!(winner.membership_epoch, Some(2));
        assert_eq!(
            winner.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(winner.roster_version, predecessor.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(winner.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(winner));
        assert_eq!(runtime.effective_verified(peer), Some(false));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn grace_sweep_cas_does_not_suspend_a_concurrent_assertion_refresh() {
        let (root, shared) = catalog_test_shared("grace-cas-refresh", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let now = predecessor.session_assertion_anchor_ms.unwrap()
            + fed_core::rdv::ASSERTION_TTL_MS
            + fed_core::rdv::ASSERTION_GRACE_MS
            + 1;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        runtime.set_before_grace_cas_wait(entered_tx, release_rx);
        let sweep_runtime = runtime.clone();
        let sweep = tokio::spawn(async move { sweep_runtime.sweep_assertion_grace(now).await });
        entered_rx.await.unwrap();

        assert!(runtime.record_assertion_refresh(peer, now).await);
        release_tx.send(()).unwrap();
        sweep.await.unwrap();

        let winner = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        );
        assert_eq!(winner.membership_epoch, Some(1));
        assert_eq!(winner.session_assertion_anchor_ms, Some(now));
        assert_eq!(winner.roster_version, predecessor.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(winner.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(winner));
        assert_eq!(runtime.effective_verified(peer), Some(true));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn grace_suspension_wins_before_a_revalidated_newer_epoch_push() {
        let (root, shared) = catalog_test_shared("grace-cas-wins-first", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let now = predecessor.session_assertion_anchor_ms.unwrap()
            + fed_core::rdv::ASSERTION_TTL_MS
            + fed_core::rdv::ASSERTION_GRACE_MS
            + 1;

        runtime.sweep_assertion_grace(now).await;
        let suspended = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            suspended.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(suspended.membership_epoch, Some(1));
        assert_eq!(
            suspended.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(suspended.roster_version, predecessor.roster_version + 1);
        assert_eq!(runtime.effective_verified(peer), Some(false));

        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        let winner = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        );
        assert_eq!(winner.membership_epoch, Some(2));
        assert_eq!(
            winner.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(winner.roster_version, predecessor.roster_version + 2);
        assert_eq!(shared.roster.entry(peer), Some(winner.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(winner));
        assert_eq!(runtime.effective_verified(peer), Some(false));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn grace_cas_loss_replaces_an_equal_version_speculative_latch() {
        let (root, shared) = catalog_test_shared("grace-cas-equal-version", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let refreshed_anchor = predecessor.session_assertion_anchor_ms.unwrap() + 1;
        assert!(
            runtime
                .record_assertion_refresh(peer, refreshed_anchor)
                .await
        );
        let winner = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(winner.roster_version, predecessor.roster_version + 1);

        assert!(
            !runtime
                .apply_grace_suspension(peer, predecessor.clone())
                .await
        );

        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        );
        assert_eq!(winner.membership_epoch, Some(1));
        assert_eq!(winner.session_assertion_anchor_ms, Some(refreshed_anchor));
        assert_eq!(winner.roster_version, predecessor.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(winner.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(winner));
        assert_eq!(runtime.effective_verified(peer), Some(true));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_failed_grace_sweeps_keep_one_retry_owner_and_refusal_latch() {
        let (root, shared) = catalog_test_shared("grace-cas-coalesce", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let now = predecessor.session_assertion_anchor_ms.unwrap()
            + fed_core::rdv::ASSERTION_TTL_MS
            + fed_core::rdv::ASSERTION_GRACE_MS
            + 1;

        for _ in 0..3 {
            shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
            runtime.sweep_assertion_grace(now).await;
            assert_eq!(runtime.router.grace_retry_counts(), (1, 1));
            assert_eq!(
                shared.store.roster_entry(peer).unwrap(),
                Some(predecessor.clone())
            );
            assert_eq!(runtime.effective_verified(peer), Some(false));
            assert!(!peer_runtime.admission.new_session_allowed());
        }

        shared.shutdown.cancel();
        tokio::task::yield_now().await;
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn grace_cas_retry_keeps_the_latch_and_original_predecessor() {
        let (root, shared) = catalog_test_shared("grace-cas-retry", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);

        assert!(
            !runtime
                .apply_grace_suspension(peer, predecessor.clone())
                .await
        );
        assert_eq!(runtime.router.grace_retry_counts(), (1, 1));
        assert_eq!(
            shared.store.roster_entry(peer).unwrap(),
            Some(predecessor.clone())
        );
        let latched = shared.roster.entry(peer).unwrap();
        assert_eq!(
            latched.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(latched.membership_epoch, Some(1));
        assert_eq!(
            latched.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(latched.roster_version, predecessor.roster_version + 1);
        assert_eq!(runtime.effective_verified(peer), Some(false));

        advance_one_roster_retry().await;
        let committed = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            committed.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(committed.membership_epoch, Some(1));
        assert_eq!(
            committed.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(committed.roster_version, predecessor.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(committed.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(committed));
        assert_eq!(runtime.effective_verified(peer), Some(false));
        assert_eq!(runtime.router.grace_retry_counts(), (0, 1));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn grace_retry_owner_picks_up_a_newer_exact_predecessor() {
        let (root, shared) = catalog_test_shared("grace-cas-newer", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert!(
            !runtime
                .apply_grace_suspension(peer, predecessor.clone())
                .await
        );

        let refreshed_anchor = predecessor.session_assertion_anchor_ms.unwrap() + 1;
        assert!(
            runtime
                .record_assertion_refresh(peer, refreshed_anchor)
                .await
        );
        let newer = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(newer.roster_version, predecessor.roster_version + 1);
        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert!(!runtime.apply_grace_suspension(peer, newer.clone()).await);
        assert_eq!(runtime.router.grace_retry_counts(), (1, 1));
        assert_eq!(runtime.effective_verified(peer), Some(false));

        advance_one_roster_retry().await;
        assert_eq!(
            shared.store.roster_entry(peer).unwrap(),
            Some(newer.clone())
        );
        assert_eq!(runtime.router.grace_retry_counts(), (1, 1));

        advance_one_roster_retry().await;
        let committed = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            committed.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(committed.roster_version, newer.roster_version + 1);
        assert_eq!(
            committed.session_assertion_anchor_ms,
            Some(refreshed_anchor)
        );
        assert_eq!(runtime.router.grace_retry_counts(), (0, 1));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn grace_retry_shutdown_releases_per_peer_ownership() {
        let (root, shared) = catalog_test_shared("grace-cas-shutdown", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert!(!runtime.apply_grace_suspension(peer, predecessor).await);
        assert_eq!(runtime.router.grace_retry_counts(), (1, 1));

        tokio::task::yield_now().await;
        shared.shutdown.cancel();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(runtime.router.grace_retry_counts(), (0, 1));
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn suspended_member_reentry_restores_same_pubkey_and_reach() {
        let (root, shared) = catalog_test_shared("suspended-reentry", Vec::new());
        let runtime = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        let peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 1,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            runtime
                .ingest_org_grant(
                    peer,
                    "org".into(),
                    "account".into(),
                    2,
                    "grant-2".into(),
                    unix_now_ms(),
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(shared.roster.effective_verified(peer));
        assert_eq!(
            shared.store.roster_entry(peer).unwrap().unwrap().provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    fn origin_recorded_body_bytes(admission: &PeerAdmission) -> u64 {
        admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .origin_send_log
            .recorded_body_bytes
    }

    fn compaction_epoch_active(admission: &PeerAdmission, epoch: &str) -> bool {
        admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .compaction_active
            .contains(epoch)
    }

    /// Mutation-test coverage for origin send-log compaction:
    /// - sentinel/watermark row retention: `send_log_compaction_nulls_bounded_old_bodies_and_preserves_row_identity`
    /// - epoch quiescence: `compaction_fence_requires_epoch_specific_guard_quiescence`
    /// - centralized mint fence: `compaction_fence_refuses_matching_and_null_epoch_mints`
    /// - RAII fence clearing: `compaction_fence_raii_clears_on_drop_panic_and_poison`
    /// - hard-cap admission, committing reservation, and drain recovery:
    ///   `hard_capacity_pre_admission_refuses_over_cap_and_maps_to_fed_busy`,
    ///   `hard_capacity_counts_committing_guards_converts_terminals_and_releases_compaction`, and
    ///   `hard_capacity_drain_latch_has_deterministic_hysteresis_recovery`
    /// - digest identity, lazy backfill, and corrupt-digest refusal:
    ///   `send_log_settle_records_blake3_digest_and_is_idempotent_on_same_body`,
    ///   `send_log_settle_lazy_backfills_null_digest_and_persists`, and
    ///   `send_log_settle_refuses_compacted_row_with_bad_digest`
    #[tokio::test]
    async fn retained_recovery_owner_blocks_compaction_until_delivery() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 90_000,
        };
        let body = b"retained-owner-body".to_vec();
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &epoch,
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", &body)
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        harness
            .admission
            .record_origin_terminal(&effect, body.len() as u64);

        let generation = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let guard_id = {
            let mut state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, generation, None, Some(epoch.clone()))
                .expect("mint retained-owner guard")
        };
        let mut guard = MutationGuard {
            authority: Arc::clone(&harness.admission),
            id: guard_id,
        };
        guard.set_effect(effect.clone());
        assert!(guard.commit_succeeded());
        guard.handoff("exercise retained recovery ownership");

        let (reply_tx, reply_rx) = oneshot::channel();
        harness.outbound.lock().await.insert(
            effect.clone(),
            OutboundEffect {
                peer_fp: harness.peer_fp.clone(),
                reply: reply_tx,
                mutating: true,
            },
        );
        let owner = RecoveryOwner {
            peer_fp: harness.peer_fp.clone(),
            admission: Arc::clone(&harness.admission),
            outbound: Arc::clone(&harness.outbound),
        };
        assert_eq!(owner.effects(), vec![effect.clone()]);
        assert_eq!(
            harness
                .store
                .send_log_compaction_epochs(&harness.peer_fp)
                .unwrap(),
            vec![epoch.clone()]
        );
        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await,
            "a retained owner makes its epoch non-quiescent"
        );
        assert_eq!(
            harness
                .store
                .send_log_compaction_epochs(&harness.peer_fp)
                .unwrap(),
            vec![epoch.clone()],
            "a fenced pass must not cursor past an epoch that needs retry"
        );
        assert!(
            !harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted
        );

        owner
            .deliver(
                &effect,
                RecoverySettlement::Recorded {
                    kind: CallFrameKind::Response,
                    body: body.clone(),
                },
            )
            .await;
        assert!(matches!(
            reply_rx.await,
            Ok(OutboundReply::Recovery(RecoverySettlement::Recorded {
                kind: CallFrameKind::Response,
                body: delivered,
            })) if delivered == body
        ));
        guard.accept_recovery_settlement();
        assert!(
            run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await,
            "delivery resolves the owner and permits compaction"
        );
        assert!(
            harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted
        );
        assert_eq!(
            origin_recorded_body_bytes(&harness.admission),
            harness
                .store
                .send_log_capacity_snapshot(&harness.peer_fp)
                .unwrap()
                .recorded_body_bytes,
            "a completed pass must release exactly the bytes removed from durable storage"
        );
        assert!(!compaction_epoch_active(&harness.admission, &epoch));
        drop(guard);
        harness.cleanup();
    }

    #[tokio::test]
    async fn aborted_compaction_awaiter_cannot_split_durable_bytes_from_capacity_mirror() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 90_004,
        };
        let body = vec![0x5a; 4096];
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &epoch,
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", &body)
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        harness
            .admission
            .record_origin_terminal(&effect, body.len() as u64);
        assert_eq!(origin_recorded_body_bytes(&harness.admission), 4096);

        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        harness
            .admission
            .pause_after_compaction_store(entered_tx, release_rx);
        let pass_store = Arc::clone(&harness.store);
        let pass_admission = Arc::clone(&harness.admission);
        let pass_peer_fp = harness.peer_fp.clone();
        let pass = tokio::spawn(async move {
            run_origin_compaction_pass(&pass_store, &pass_peer_fp, &pass_admission).await
        });

        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .expect("blocking compaction unit should reach its post-commit hook")
            .expect("blocking compaction unit dropped its post-commit hook");
        assert!(
            harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted,
            "the durable compaction commits before the test pauses the blocking unit"
        );
        assert_eq!(
            origin_recorded_body_bytes(&harness.admission),
            body.len() as u64,
            "the test must pause before the in-memory capacity release"
        );
        assert!(compaction_epoch_active(&harness.admission, &epoch));

        pass.abort();
        assert!(pass.await.unwrap_err().is_cancelled());
        release_tx
            .send(())
            .expect("blocking compaction unit should still run after awaiter abort");
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if origin_recorded_body_bytes(&harness.admission) == 0
                    && !compaction_epoch_active(&harness.admission, &epoch)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("blocking compaction unit must finish its mirror release and fence cleanup");
        assert_eq!(
            origin_recorded_body_bytes(&harness.admission),
            harness
                .store
                .send_log_capacity_snapshot(&harness.peer_fp)
                .unwrap()
                .recorded_body_bytes
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn compaction_error_drops_fence_without_releasing_capacity() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 90_005,
        };
        let body = b"corrupt-digest-body";
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &epoch,
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", body)
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        harness
            .admission
            .record_origin_terminal(&effect, body.len() as u64);
        let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
        conn.execute(
            "UPDATE send_log SET body_digest = ?3 WHERE incarnation = ?1 AND seq = ?2",
            rusqlite::params![effect.incarnation, effect.seq as i64, vec![0_u8]],
        )
        .unwrap();
        drop(conn);

        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await
        );
        assert!(!compaction_epoch_active(&harness.admission, &epoch));
        assert_eq!(
            origin_recorded_body_bytes(&harness.admission),
            body.len() as u64,
            "a failed transaction must not release in-memory capacity"
        );
        let durable = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert!(!durable.body_compacted);
        assert_eq!(durable.outcome_body.as_deref(), Some(body.as_slice()));
        harness.cleanup();
    }

    #[test]
    fn compaction_fence_refuses_matching_and_null_epoch_mints() {
        let admission = PeerAdmission::new();
        let fence = admission
            .try_begin_compaction("epoch-a")
            .expect("an empty epoch is quiescent");
        let mut state = admission
            .state
            .lock()
            .expect("peer admission lock poisoned");
        assert_eq!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch-a".to_string())),
            Err(MutationAdmissionError::Busy)
        );
        assert_eq!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, None),
            Err(MutationAdmissionError::Busy),
            "a NULL epoch must fail closed against every active fence"
        );
        assert!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch-b".to_string()))
                .is_ok()
        );
        drop(state);
        drop(fence);
    }

    #[tokio::test]
    async fn compaction_fence_surfaces_busy_from_begin_mutation() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let fence = harness
            .admission
            .try_begin_compaction(&harness.negotiated.peer_ledger_epoch)
            .expect("the active epoch starts without an origin guard");
        assert!(matches!(
            harness
                .handler(true, 1_000)
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_busy"
        ));
        drop(fence);
        harness.cleanup();
    }

    #[test]
    fn compaction_fence_requires_epoch_specific_guard_quiescence() {
        for blocking_state in [
            MutationGuardState::Committing,
            MutationGuardState::Armed,
            MutationGuardState::HandedOff,
        ] {
            let admission = PeerAdmission::new();
            {
                let mut state = admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned");
                let id = PeerAdmission::mint_guard_locked(
                    &mut state,
                    1,
                    None,
                    Some("epoch-a".to_string()),
                )
                .unwrap();
                state.guards.get_mut(&id).unwrap().state = blocking_state;
            }
            assert!(
                admission.try_begin_compaction("epoch-a").is_none(),
                "{blocking_state:?} must block its own epoch"
            );
        }

        let admission = PeerAdmission::new();
        {
            let mut state = admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch-a".to_string()))
                .unwrap();
        }
        let other_epoch_fence = admission
            .try_begin_compaction("epoch-b")
            .expect("an epoch-A guard must not block epoch-B compaction");
        drop(other_epoch_fence);
        {
            let mut state = admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, 1, None, None).unwrap();
        }
        assert!(
            admission.try_begin_compaction("epoch-b").is_none(),
            "an unstamped guard blocks every epoch"
        );
    }

    #[test]
    fn compaction_fence_raii_clears_on_drop_panic_and_poison() {
        let admission = PeerAdmission::new();
        let fence = admission.try_begin_compaction("epoch-a").unwrap();
        assert!(admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .compaction_active
            .contains("epoch-a"));
        drop(fence);
        assert!(!admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .compaction_active
            .contains("epoch-a"));

        let panic_admission = Arc::clone(&admission);
        let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _fence = panic_admission.try_begin_compaction("epoch-a").unwrap();
            panic!("exercise compaction fence unwind cleanup");
        }));
        assert!(panic_result.is_err());
        assert!(!admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .compaction_active
            .contains("epoch-a"));

        let poison_admission = Arc::clone(&admission);
        let poison_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _lock = poison_admission.state.lock().unwrap();
            panic!("poison the authority mutex before fence cleanup");
        }));
        assert!(poison_result.is_err());
        let fence = admission
            .try_begin_compaction("epoch-a")
            .expect("fence acquisition recovers a poisoned authority mutex");
        drop(fence);
        assert!(!admission
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .compaction_active
            .contains("epoch-a"));
    }

    #[tokio::test]
    async fn origin_compaction_task_polls_and_wakes_on_epoch_quiescence() {
        async fn wait_compacted(store: &FedStore, effect: &EffectRef) {
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if store
                        .send_log_get(effect)
                        .unwrap()
                        .is_some_and(|row| row.body_compacted)
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("compaction task should make progress");
        }

        let poll_harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let poll_effect = EffectRef {
            incarnation: poll_harness.store.incarnation().to_string(),
            seq: 90_001,
        };
        poll_harness
            .store
            .send_log_intent(
                &poll_harness.peer_fp,
                "peer-incarnation",
                &poll_harness.negotiated.peer_ledger_epoch,
                &poll_effect,
                "mod",
                "op",
            )
            .unwrap();
        poll_harness
            .store
            .send_log_settle(&poll_effect, "response", b"poll-body")
            .unwrap();
        poll_harness
            .store
            .age_send_log_settlement_for_test(
                &poll_effect,
                crate::store::BODY_RETENTION_FLOOR_MS + 1,
            )
            .unwrap();
        let poll_shutdown = CancellationToken::new();
        let poll_task = tokio::spawn(run_origin_compaction_task(
            Arc::clone(&poll_harness.store),
            poll_harness.peer_fp.clone(),
            Arc::clone(&poll_harness.admission),
            poll_shutdown.clone(),
            Duration::from_millis(5),
        ));
        wait_compacted(&poll_harness.store, &poll_effect).await;
        poll_shutdown.cancel();
        poll_task.await.unwrap();
        poll_harness.cleanup();

        let event_harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let event_epoch = event_harness.negotiated.peer_ledger_epoch.clone();
        let event_effect = EffectRef {
            incarnation: event_harness.store.incarnation().to_string(),
            seq: 90_002,
        };
        event_harness
            .store
            .send_log_intent(
                &event_harness.peer_fp,
                "peer-incarnation",
                &event_epoch,
                &event_effect,
                "mod",
                "op",
            )
            .unwrap();
        event_harness
            .store
            .send_log_settle(&event_effect, "response", b"event-body")
            .unwrap();
        event_harness
            .store
            .age_send_log_settlement_for_test(
                &event_effect,
                crate::store::BODY_RETENTION_FLOOR_MS + 1,
            )
            .unwrap();
        event_harness
            .admission
            .observe_compaction_epoch(&event_epoch);
        let generation = event_harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let guard_id = {
            let mut state = event_harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, generation, None, Some(event_epoch))
                .unwrap()
        };
        let mut guard = MutationGuard {
            authority: Arc::clone(&event_harness.admission),
            id: guard_id,
        };
        let event_shutdown = CancellationToken::new();
        let event_task = tokio::spawn(run_origin_compaction_task(
            Arc::clone(&event_harness.store),
            event_harness.peer_fp.clone(),
            Arc::clone(&event_harness.admission),
            event_shutdown.clone(),
            Duration::from_secs(30),
        ));
        tokio::task::yield_now().await;
        guard.commit_failed();
        wait_compacted(&event_harness.store, &event_effect).await;
        event_shutdown.cancel();
        event_task.await.unwrap();
        drop(guard);
        event_harness.cleanup();
    }

    #[tokio::test]
    async fn quiescence_pass_skips_fresh_body_write_but_compacts_when_age_eligible() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 90_003,
        };
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &epoch,
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", b"fresh-body")
            .unwrap();

        let generation = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let guard_id = {
            let mut state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, generation, None, Some(epoch)).unwrap()
        };
        let mut guard = MutationGuard {
            authority: Arc::clone(&harness.admission),
            id: guard_id,
        };
        guard.commit_failed();

        let fresh_commits = harness.store.durable_transaction_commit_count();
        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await
        );
        assert_eq!(
            harness.store.durable_transaction_commit_count(),
            fresh_commits,
            "a quiescence wake must not open a write transaction for a fresh body"
        );
        assert!(
            !harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted
        );

        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        let eligible_commits = harness.store.durable_transaction_commit_count();
        assert!(
            run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await
        );
        assert_eq!(
            harness.store.durable_transaction_commit_count(),
            eligible_commits + 1,
            "an age-eligible body must still be compacted in one write transaction"
        );
        assert!(
            harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted
        );

        drop(guard);
        harness.cleanup();
    }

    #[test]
    fn null_epoch_guard_matches_every_epoch_check() {
        // Fail-closed: unstamped guards participate in every epoch quiescence scan.
        assert!(guard_matches_epoch(None, "epoch-a"));
        assert!(guard_matches_epoch(None, "epoch-b"));
        assert!(guard_matches_epoch(Some("epoch-a"), "epoch-a"));
        assert!(!guard_matches_epoch(Some("epoch-a"), "epoch-b"));
    }

    #[test]
    fn mint_guard_locked_stamps_epoch_and_busy_is_fed_busy() {
        let admission = PeerAdmission::new();
        let mut state = admission
            .state
            .lock()
            .expect("peer admission lock poisoned");

        let id =
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("peer-epoch-1".to_string()))
                .expect("mint should succeed");
        let entry = state.guards.get(&id).expect("guard entry");
        assert_eq!(entry.peer_ledger_epoch.as_deref(), Some("peer-epoch-1"));
        assert_eq!(entry.state, MutationGuardState::Committing);
        assert_eq!(state.generations.get(&1).map(|g| g.committing), Some(1));

        // Deliberate NULL stamp (test-only path) remains fail-closed for scans.
        let null_id =
            PeerAdmission::mint_guard_locked(&mut state, 1, None, None).expect("null epoch mint");
        let null_entry = state.guards.get(&null_id).expect("null-epoch guard");
        assert!(null_entry.peer_ledger_epoch.is_none());
        assert!(guard_matches_epoch(
            null_entry.peer_ledger_epoch.as_deref(),
            "any-epoch"
        ));

        // Busy Result surface: begin_mutation / handle_request map this to fed_busy.
        state.test_force_mint_busy = true;
        assert_eq!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("peer-epoch-1".to_string())),
            Err(MutationAdmissionError::Busy)
        );
        let fed_code = match MutationAdmissionError::Busy {
            MutationAdmissionError::Busy => "fed_busy",
            MutationAdmissionError::Closed => "fed_partition",
            MutationAdmissionError::Suspended => "fed_suspended",
            MutationAdmissionError::Tombstoned => "fed_tombstoned",
        };
        assert_eq!(fed_code, "fed_busy");
    }

    #[tokio::test]
    async fn hard_capacity_pre_admission_refuses_over_cap_and_maps_to_fed_busy() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        harness
            .admission
            .configure_origin_send_log_capacity_for_test(100, 60, 40);
        {
            let mut state = harness.admission.state.lock().unwrap();
            state.origin_send_log.recorded_body_bytes = 59;
        }
        let mut under_cap = harness
            .admission
            .begin_mutation(Arc::clone(&harness.lane), None)
            .await
            .expect("usage plus reservation below the hard cap admits");
        under_cap.guard.commit_failed();
        drop(under_cap);

        {
            let mut state = harness.admission.state.lock().unwrap();
            state.origin_send_log.recorded_body_bytes = 61;
        }
        assert!(matches!(
            harness
                .handler(true, 1_000)
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_busy"
        ));
        harness.cleanup();
    }

    #[test]
    fn hard_capacity_counts_committing_guards_converts_terminals_and_releases_compaction() {
        let admission = PeerAdmission::new();
        admission.configure_origin_send_log_capacity_for_test(100, 60, 60);
        let effect = EffectRef {
            incarnation: "origin".to_string(),
            seq: 1,
        };
        let guard_id = {
            let mut state = admission.state.lock().unwrap();
            let id = PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into()))
                .expect("the first committing guard reserves capacity");
            assert_eq!(PeerAdmission::origin_send_log_usage_locked(&state), 60);
            assert_eq!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy),
                "a guard minted before its intent is written must reserve worst-case bytes"
            );
            id
        };
        let mut guard = MutationGuard {
            authority: Arc::clone(&admission),
            id: guard_id,
        };
        guard.set_effect(effect.clone());
        admission.record_origin_terminal(&effect, 7);
        assert_eq!(
            PeerAdmission::origin_send_log_usage_locked(&admission.state.lock().unwrap()),
            7,
            "recording converts the worst-case reservation to actual body bytes"
        );
        admission.release_compacted_origin_bodies(7);
        assert_eq!(
            PeerAdmission::origin_send_log_usage_locked(&admission.state.lock().unwrap()),
            0,
            "compacting a body releases its logical bytes immediately"
        );
        guard.commit_failed();
    }

    #[test]
    fn hard_capacity_reconstructs_unsettled_reservations_after_restart() {
        let root = temp_dir("origin-capacity-restart");
        let desc = descriptor(&root);
        let peer_fp = "peer-restart";
        let effect = {
            let store = FedStore::open(&desc).unwrap();
            let effect = EffectRef {
                incarnation: store.incarnation().to_string(),
                seq: 77_001,
            };
            store
                .send_log_intent(
                    peer_fp,
                    "peer-incarnation",
                    "peer-epoch",
                    &effect,
                    "mod",
                    "op",
                )
                .unwrap();
            effect
        };

        let reopened = FedStore::open(&desc).unwrap();
        let admission = PeerAdmission::new();
        admission.configure_origin_send_log_capacity_for_test(100, 60, 60);
        assert!(
            !admission.reconstruct_origin_send_log_capacity(&reopened, peer_fp),
            "the restart rebuild succeeds without an unnecessary compaction wake"
        );
        let mut state = admission.state.lock().unwrap();
        assert_eq!(PeerAdmission::origin_send_log_usage_locked(&state), 60);
        assert_eq!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("peer-epoch".into())),
            Err(MutationAdmissionError::Busy),
            "an unsettled row reconstructed after restart remains a reservation"
        );
        assert!(
            state
                .origin_send_log
                .restarted_reservations
                .contains_key(&effect),
            "the durable intent row is the restart reservation source"
        );
        drop(state);
        drop(reopened);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn hard_capacity_drain_latch_has_deterministic_hysteresis_recovery() {
        let admission = PeerAdmission::new();
        admission.configure_origin_send_log_capacity_for_test(100, 60, 10);
        {
            let mut state = admission.state.lock().unwrap();
            state.origin_send_log.recorded_body_bytes = 100;
            assert_eq!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy)
            );
            assert!(state.origin_send_log.drained);
            state.origin_send_log.recorded_body_bytes = 59;
            assert_eq!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy),
                "the latch holds until a post-drain pass establishes recovery"
            );
        }
        admission.finish_origin_capacity_compaction_pass();
        let mut state = admission.state.lock().unwrap();
        assert!(!state.origin_send_log.drained);
        assert!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())).is_ok(),
            "a zero-row post-drain pass clears the latch below recovery"
        );
    }

    #[test]
    fn authority_generation_changes_only_when_exposure_authority_changes() {
        let admission = PeerAdmission::new();
        let initial = admission.authority_snapshot();
        assert_eq!(initial.authority_generation, 0);
        let exposure = vec![ExposeEntry::Tool {
            module: "org-only".to_string(),
            tool: "read".to_string(),
        }];
        assert!(
            admission.set_org_grant_exposure(Some(exposure.clone()), ExposureProvenance::OrgGrant,)
        );
        let changed = admission.authority_snapshot();
        assert_eq!(changed.authority_generation, 1);
        assert_eq!(
            changed.org_grant_exposure.as_deref(),
            Some(exposure.as_slice())
        );
        assert!(admission.set_org_grant_exposure(Some(exposure), ExposureProvenance::OrgGrant,));
        assert_eq!(admission.authority_snapshot().authority_generation, 1);
        assert!(admission.set_org_grant_exposure(None, ExposureProvenance::Local));
        assert_eq!(admission.authority_snapshot().authority_generation, 2);
    }

    #[tokio::test]
    async fn inbound_admission_gate_does_not_clone_the_local_roster_entry() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let local_membership = Arc::clone(&harness.admission.local_membership);
        let generation = local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 2,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(4),
                grant_ref: Some("grant-4".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-4".into()),
                resync_required: false,
            })
            .expect("local membership generation advances");

        let before_full_snapshot = local_membership.full_snapshot_count();
        let full = local_membership.snapshot();
        assert_eq!(
            local_membership.full_snapshot_count(),
            before_full_snapshot + 1
        );
        assert_eq!(full.generation, generation);
        let before_hot_path = local_membership.full_snapshot_count();

        let permit_snapshot = harness.admission.authority_snapshot();
        let permit = harness
            .admission
            .inbound_permit_with_local_generation(
                permit_snapshot.session_generation,
                permit_snapshot.authority_generation,
                generation,
            )
            .expect("current local membership admits an inbound call");
        let _handoff_guard = permit
            .admit_dispatch()
            .expect("unchanged local membership admits the handoff");
        let dispatch_snapshot = harness.admission.authority_snapshot();
        let _running_guard = harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "mutate",
                &dispatch_snapshot,
            )
            .expect("unchanged local membership admits final dispatch");

        assert_eq!(local_membership.full_snapshot_count(), before_hot_path);
        drop(session);
        harness.cleanup();
    }

    #[tokio::test]
    async fn inbound_exposure_snapshots_share_one_arc_allocation() {
        let harness = Harness::new(&[]).await;
        let exposure = vec![exposure_entry("remote", "mutate")];
        assert!(harness
            .admission
            .set_org_grant_exposure(Some(exposure), ExposureProvenance::OrgGrant,));

        let state_exposure = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .org_grant_exposure
            .clone()
            .expect("dynamic exposure is installed");
        let authority_snapshot = harness.admission.authority_snapshot();
        let authority_exposure = authority_snapshot
            .org_grant_exposure
            .as_ref()
            .expect("authority snapshot carries dynamic exposure");
        assert!(Arc::ptr_eq(&state_exposure, authority_exposure));

        let permit = harness
            .admission
            .inbound_permit(
                authority_snapshot.session_generation,
                authority_snapshot.authority_generation,
            )
            .expect("current authority grants an inbound permit");
        let permit_exposure = permit
            .snapshot
            .org_grant_exposure
            .as_ref()
            .expect("inbound permit carries dynamic exposure");
        assert!(Arc::ptr_eq(&state_exposure, permit_exposure));

        let call_snapshot = permit.snapshot.clone();
        assert!(Arc::ptr_eq(
            &state_exposure,
            call_snapshot
                .org_grant_exposure
                .as_ref()
                .expect("call snapshot carries dynamic exposure")
        ));
        harness.cleanup();
    }

    fn exposure_entry(module: &str, tool: &str) -> ExposeEntry {
        ExposeEntry::Tool {
            module: module.to_string(),
            tool: tool.to_string(),
        }
    }

    fn exposure_test_authority() -> (PathBuf, Arc<FedStore>, Arc<PeerAdmission>, PublicKey) {
        let root = temp_dir("exposure-reconcile");
        let store = Arc::new(FedStore::open(&descriptor(&root)).expect("open exposure store"));
        let peer = DeviceKeypair::generate()
            .expect("generate exposure peer")
            .public();
        let admission = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        (root, store, admission, peer)
    }

    fn exposure_catalog_module() -> fed_core::catalog::LocalModule {
        fed_core::catalog::LocalModule {
            module_id: "remote".to_string(),
            module_version: "1".to_string(),
            concurrency: Some(fed_core::catalog::WireConcurrency::Serial),
            tools: vec![fed_core::catalog::LocalTool {
                name: "mutate".to_string(),
                description: None,
                execution_mode: WireExecutionMode::Mutating,
                schema: serde_json::json!({"type": "object"}),
            }],
            management: None,
        }
    }

    fn catalog_module_count(frame: FedFrame) -> usize {
        serde_json::from_slice::<serde_json::Value>(&frame.body).expect("catalog body is JSON")
            ["modules"]
            .as_array()
            .expect("catalog modules is an array")
            .len()
    }

    #[tokio::test]
    async fn restart_exposure_read_failure_stays_denied_until_periodic_recovery() {
        let (root, mut shared) = catalog_test_shared("exposure-restart-error", Vec::new());
        let peer = DeviceKeypair::generate()
            .expect("generate exposure peer")
            .public();
        Arc::get_mut(&mut shared)
            .expect("test shared has one owner")
            .profile = Profile::parse(
            &format!(
                r#"{{
                  "device_key_path": "/tmp/fed-exposure-restart.key",
                  "peers": [{{
                    "name": "exposure-restart-peer",
                    "public_key_hex": "{}",
                    "expose": [{{ "module": "remote", "tool": "mutate" }}],
                    "bind_identity": {{ "project_root": ".", "harness": "h", "session": "s" }}
                  }}]
                }}"#,
                peer.to_hex()
            ),
            shared.keypair.public(),
        )
        .expect("exposure restart profile parses");
        let durable = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 3,
            authority_generation: 4,
        };
        shared
            .store
            .exposure_record_set_for_test(peer, &durable)
            .expect("seed deny-all exposure");
        shared
            .store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .expect("seed verified roster");
        shared.store.fault_hooks().arm(FaultPoint::ExposureRead);

        let (_peers, _router, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        let admission = runtime
            .peers
            .lock()
            .expect("peer map lock")
            .get(&peer)
            .expect("profile peer runtime")
            .admission
            .clone();
        let failed = admission.authority_snapshot();
        assert!(failed.effective_verified, "the roster read succeeded");
        assert!(failed.exposure_indeterminate);
        assert_eq!(failed.org_grant_exposure, None);
        assert!(!admission.new_session_allowed());

        let recovery = runtime.spawn_exposure_recovery();
        tokio::time::timeout(Duration::from_secs(2), async {
            while admission.exposure_indeterminate() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("periodic recovery resolves the readable durable row");
        let recovered = admission.authority_snapshot();
        assert!(!recovered.exposure_indeterminate);
        assert_eq!(recovered.org_grant_exposure.as_deref(), Some(&[][..]));
        assert_eq!(recovered.exposure_provenance, ExposureProvenance::OrgGrant);
        assert_eq!(recovered.exposure_generation, durable.exposure_generation);
        assert!(recovered.authority_generation > failed.authority_generation);
        assert!(recovered.authority_generation > durable.authority_generation);
        assert!(admission.new_session_allowed());

        shared.shutdown.cancel();
        recovery.await.expect("exposure recovery task exits");
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn indeterminate_exposure_denies_every_surface_and_catalog_recovers_same_generation() {
        let mut harness = Harness::new(&[]).await;
        let durable = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("remote", "mutate")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 7,
            authority_generation: 4,
        };
        harness
            .store
            .exposure_record_set_for_test(harness.peer_public, &durable)
            .expect("seed granted exposure");
        let admission = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&harness.store),
            harness.peer_public,
            Arc::clone(&harness.health),
            "peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.reconstruct_origin_send_log_capacity(&harness.store, &harness.peer_fp);
        let (generation, _, _) = admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .expect("resolved exposure permits the session");
        let slot = PeerLinkHandle::with_session(harness.handle.clone());
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(admission.final_install(
            generation,
            &slot,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));
        harness.admission = Arc::clone(&admission);
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let local = LocalCatalog {
            generation: 41,
            modules: vec![exposure_catalog_module()],
        };
        let mut last_sent = None;
        session.send_snapshot(&local, &mut last_sent).await;
        assert_eq!(
            catalog_module_count(harness.next_peer_frame(Duration::from_secs(1)).await),
            1
        );

        let before = admission.authority_snapshot();
        let permit = admission
            .inbound_permit(before.session_generation, before.authority_generation)
            .expect("resolved authority mints an early permit");
        assert!(admission.mark_exposure_indeterminate());
        let denied = admission.authority_snapshot();
        assert!(denied.exposure_indeterminate);
        assert!(denied.authority_generation > before.authority_generation);
        assert!(!admission.new_session_allowed());
        assert!(admission
            .inbound_permit(denied.session_generation, denied.authority_generation)
            .is_none());
        assert!(permit.admit_dispatch().is_none());
        let bypassed_early_gate = InboundAdmissionPermit {
            authority: Arc::downgrade(&admission),
            generation: denied.session_generation,
            snapshot: denied.clone(),
        };
        assert!(
            bypassed_early_gate.admit_dispatch().is_none(),
            "admit_dispatch independently rejects matching indeterminate authority"
        );
        assert!(admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "mutate",
                &denied,
            )
            .is_none());

        session.send_snapshot(&local, &mut last_sent).await;
        assert_eq!(
            catalog_module_count(harness.next_peer_frame(Duration::from_secs(1)).await),
            0,
            "the same local catalog generation publishes an authority withdrawal"
        );

        assert!(admission
            .recover_indeterminate_exposure()
            .await
            .expect("durable recovery succeeds"));
        let restored = admission.authority_snapshot();
        assert!(!restored.exposure_indeterminate);
        assert_eq!(
            restored.org_grant_exposure.as_deref(),
            durable.org_grant_exposure.as_deref()
        );
        assert_eq!(restored.exposure_generation, durable.exposure_generation);
        assert!(restored.authority_generation > denied.authority_generation);
        assert!(admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "mutate",
                &restored,
            )
            .is_some());
        session.send_snapshot(&local, &mut last_sent).await;
        assert_eq!(
            catalog_module_count(harness.next_peer_frame(Duration::from_secs(1)).await),
            1,
            "recovery republishes the catalog without a daemon catalog change"
        );

        drop(session);
        harness.cleanup();
    }

    #[tokio::test]
    async fn absent_member_recovers_existing_record_and_repeated_errors_never_fallback() {
        let (root, store, _admission, peer) = exposure_test_authority();
        let durable = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("mod", "narrow")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 5,
            authority_generation: 8,
        };
        store
            .exposure_record_set_for_test(peer, &durable)
            .expect("seed narrow durable exposure");
        store.fault_hooks().arm(FaultPoint::ExposureRead);
        let admission = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let latched_generation = admission.authority_snapshot().authority_generation;
        for _ in 0..3 {
            store.fault_hooks().arm(FaultPoint::ExposureRead);
            assert!(admission.recover_indeterminate_exposure().await.is_err());
            let snapshot = admission.authority_snapshot();
            assert!(snapshot.exposure_indeterminate);
            assert_eq!(snapshot.org_grant_exposure, None);
            assert_eq!(snapshot.authority_generation, latched_generation);
        }

        let commits = store.durable_transaction_commit_count();
        assert!(
            admission
                .reconcile_exposure(MemberExposureClaims::from_claim(None, true), &[])
                .await
        );
        let recovered = admission.authority_snapshot();
        assert!(!recovered.exposure_indeterminate);
        assert_eq!(
            recovered.org_grant_exposure.as_deref(),
            durable.org_grant_exposure.as_deref()
        );
        assert_eq!(recovered.exposure_provenance, durable.exposure_provenance);
        assert_eq!(recovered.exposure_generation, durable.exposure_generation);
        assert!(recovered.authority_generation > latched_generation);
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits,
            "AbsentMember recovery reads existing authority without persisting a target"
        );
        assert_eq!(
            store.exposure_record(peer).unwrap().unwrap(),
            durable,
            "AbsentMember recovery never synthesizes static fallback or withdrawal"
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn live_a2_claim_wiring_reconciles_carriage_tri_state_and_fails_closed() {
        let (root, mut shared) = catalog_test_shared("a2-exposure-carriage", Vec::new());
        let peer = DeviceKeypair::generate()
            .expect("generate A2 carriage peer")
            .public();
        let profile = Profile::parse(
            &format!(
                r#"{{
                  "device_key_path": "/tmp/fed-a2-carriage.key",
                  "peers": [{{
                    "name": "a2-carriage-peer",
                    "public_key_hex": "{}",
                    "expose": [{{ "module": "legacy", "tool": "static" }}],
                    "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }}
                  }}]
                }}"#,
                peer.to_hex()
            ),
            shared.keypair.public(),
        )
        .expect("A2 carriage profile parses");
        Arc::get_mut(&mut shared)
            .expect("test shared has one owner")
            .profile = profile;
        let (peer_runtimes, _router, runtime) = build_runtimes_with_control(shared);

        let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/room2-fed-exposure-carriage.json");
        let fixture: serde_json::Value = serde_json::from_slice(
            &std::fs::read(&fixture_path).expect("vendored A2 carriage fixture readable"),
        )
        .expect("vendored A2 carriage fixture is valid JSON");
        let populated = fixture["cases"]["present_non_empty"].clone();
        let empty = fixture["cases"]["present_empty_withdrawal"].clone();
        let absent = fixture["cases"]["absent_for_non_member"].clone();

        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &populated, true)
                .await
        );
        let admission = runtime
            .peers
            .lock()
            .expect("peer map lock")
            .get(&peer)
            .expect("A2 carriage peer runtime")
            .admission
            .clone();
        let populated_snapshot = admission.authority_snapshot();
        // The live A2 parse must remain here: this verifies that a populated
        // claim is stored in org_grant_exposure; treating it as absent leaves
        // the field unset and fails the assertions below.
        let populated_set = populated_snapshot
            .org_grant_exposure
            .clone()
            .expect("present populated A2 claim is authoritative");
        assert!(populated_set.contains(&ExposeEntry::Tool {
            module: "cortexkit-credentials".into(),
            tool: "credential_get".into(),
        }));
        assert!(populated_set.contains(&ExposeEntry::Operation {
            module: "ck-quota".into(),
            operation: "usage.read".into(),
        }));
        let static_set = vec![ExposeEntry::Tool {
            module: "legacy".into(),
            tool: "static".into(),
        }];
        let effective = fed_core::profile::effective_expose(
            populated_snapshot.org_grant_exposure.as_deref(),
            &static_set,
        );
        assert_eq!(effective, populated_set.as_ref());
        assert!(!effective.contains(&static_set[0]));
        let peer_definition = &peer_runtimes[0].peer;
        assert!(peer_definition.exposes_tool(
            "cortexkit-credentials",
            "credential_get",
            true,
            populated_snapshot.org_grant_exposure.as_deref(),
        ));
        assert!(peer_definition.exposes_operation(
            "ck-quota",
            "usage.read",
            true,
            populated_snapshot.org_grant_exposure.as_deref(),
        ));
        assert!(!peer_definition.exposes_tool(
            "legacy",
            "static",
            true,
            populated_snapshot.org_grant_exposure.as_deref(),
        ));

        // Present-empty is the explicit deny-all claim, not static fallback.
        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &empty, true)
                .await
        );
        let empty_snapshot = admission.authority_snapshot();
        assert_eq!(empty_snapshot.org_grant_exposure.as_deref(), Some(&[][..]));
        assert!(fed_core::profile::effective_expose(
            empty_snapshot.org_grant_exposure.as_deref(),
            &static_set,
        )
        .is_empty());
        assert!(!peer_definition.exposes_tool(
            "cortexkit-credentials",
            "credential_get",
            true,
            empty_snapshot.org_grant_exposure.as_deref(),
        ));
        assert!(!peer_definition.exposes_tool(
            "legacy",
            "static",
            true,
            empty_snapshot.org_grant_exposure.as_deref(),
        ));

        // Omission for an active member is a schema violation and leaves the
        // last durable deny-all authority unchanged.
        let generation_after_empty = empty_snapshot.exposure_generation;
        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &absent, true)
                .await
        );
        let absent_member_snapshot = admission.authority_snapshot();
        assert_eq!(
            absent_member_snapshot.org_grant_exposure.as_deref(),
            Some(&[][..]),
            "absent member claim must not widen to static exposure"
        );
        assert_eq!(
            absent_member_snapshot.exposure_generation,
            generation_after_empty
        );

        // A malformed claim follows the same no-change path, even when the
        // caller cannot establish a membership fact.
        let malformed = serde_json::json!({ "federation_exposure": null });
        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &malformed, false)
                .await
        );
        let malformed_snapshot = admission.authority_snapshot();
        assert_eq!(
            malformed_snapshot.org_grant_exposure.as_deref(),
            Some(&[][..])
        );
        assert_eq!(
            malformed_snapshot.exposure_generation,
            generation_after_empty
        );

        runtime.shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn exposure_reconcile_covers_discriminants_transitions_and_d0() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let delete = exposure_entry("mod", "delete");
        let static_expose = vec![read.clone()];
        let provisional = Arc::new(StdMutex::new(None));
        let admission_for_hook = Arc::clone(&admission);
        let provisional_for_hook = Arc::clone(&provisional);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureCas, move || {
                *provisional_for_hook.lock().unwrap() =
                    Some(admission_for_hook.authority_snapshot());
            });

        // D0 is static Local; the first OrgGrant target intersects it before
        // publishing the target, even when the target is disjoint.
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![write.clone()]), true),
                    &static_expose,
                )
                .await
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[write.clone()][..])
        );
        let provisional = provisional
            .lock()
            .unwrap()
            .clone()
            .expect("phase-2 observation");
        assert_eq!(provisional.authority_generation, 2);
        assert_eq!(provisional.org_grant_exposure.as_deref(), Some(&[][..]));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .exposure_generation,
            1
        );

        // PresentEmpty is deny-all, while a member claim that is absent is a
        // schema violation and leaves the last durable target untouched.
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(Vec::new()), true),
                    &static_expose,
                )
                .await
        );
        let denied = admission.authority_snapshot();
        assert_eq!(denied.org_grant_exposure.as_deref(), Some(&[][..]));
        let generation = denied.exposure_generation;
        assert!(
            admission
                .reconcile_exposure(MemberExposureClaims::from_claim(None, true), &static_expose,)
                .await
        );
        assert_eq!(
            admission.authority_snapshot().exposure_generation,
            generation
        );
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(Vec::new())
        );

        // A pure widening is published only after its CAS and a reassertion
        // skips the CAS and both generation counters.
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![read.clone(), write.clone()]), true),
                    &static_expose,
                )
                .await
        );
        let widened = admission.authority_snapshot();
        assert_eq!(
            widened.org_grant_exposure.as_deref(),
            Some(&[read.clone(), write.clone()][..])
        );
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(
                        Some(vec![read.clone(), delete.clone()]),
                        true
                    ),
                    &static_expose,
                )
                .await
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[read.clone(), delete.clone()][..])
        );
        let commits = store.durable_transaction_commit_count();
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(
                        Some(vec![read.clone(), delete.clone()]),
                        true
                    ),
                    &static_expose,
                )
                .await
        );
        assert_eq!(store.durable_transaction_commit_count(), commits);

        // Membership ending is None/static fallback, distinct from an absent
        // claim for an active member.
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(None, false),
                    &static_expose,
                )
                .await
        );
        let fallback = admission.authority_snapshot();
        assert_eq!(fallback.org_grant_exposure, None);
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            None
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn exposure_reconcile_cas_exhaustion_retains_accepted_narrowing() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let static_expose = vec![read];
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 3);

        assert!(
            !admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![write]), true),
                    &static_expose,
                )
                .await
        );

        let snapshot = admission.authority_snapshot();
        assert_eq!(snapshot.org_grant_exposure.as_deref(), Some(&[][..]));
        assert!(!snapshot.exposure_indeterminate);
        assert!(store.exposure_record(peer).unwrap().is_none());
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn exposure_retry_eventually_commits_the_retained_narrowing() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let static_expose = vec![read.clone(), write.clone()];
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(static_expose.clone()), true),
                    &static_expose,
                )
                .await
        );
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 3);

        assert!(
            !admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![read.clone()]), true),
                    &static_expose,
                )
                .await
        );
        assert_eq!(admission.exposure_retry_state(), (true, Some(2), 1));
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(std::slice::from_ref(&read))
        );

        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        assert_eq!(admission.exposure_retry_state(), (false, None, 1));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(vec![read.clone()])
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[read][..])
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn newer_exhausted_reconcile_supersedes_stale_retry_without_second_worker() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let delete = exposure_entry("mod", "delete");
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 3);
        assert!(
            !admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![write]), true),
                    std::slice::from_ref(&read),
                )
                .await
        );
        let first_authority = admission.authority_snapshot().authority_generation;

        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 3);
        assert!(
            !admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![delete.clone()]), true),
                    &[read],
                )
                .await
        );
        let second = admission.authority_snapshot();
        assert!(second.authority_generation > first_authority);
        assert_eq!(admission.exposure_retry_state(), (true, Some(2), 1));

        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        assert_eq!(admission.exposure_retry_state(), (false, None, 1));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(vec![delete])
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn newer_successful_reconcile_invalidates_the_sleeping_stale_worker() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let delete = exposure_entry("mod", "delete");
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 3);
        assert!(
            !admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![write]), true),
                    std::slice::from_ref(&read),
                )
                .await
        );
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![delete.clone()]), true),
                    &[read],
                )
                .await
        );

        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        assert_eq!(admission.exposure_retry_state(), (false, None, 1));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(vec![delete])
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn restart_reconstructs_roster_narrowing_before_local_trust_is_reachable() {
        let (root, store, _admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let durable = DurableExposureRecord {
            org_grant_exposure: Some(vec![write]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 4,
            authority_generation: 8,
        };
        store
            .exposure_record_set_for_test(peer, &durable)
            .expect("seed durable org exposure");
        let local = RosterEntry::local(LocalTrust::Verified, 9);
        store
            .roster_upsert(peer, local.clone())
            .expect("seed durable local roster");
        let admission = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.publish_roster_entry(local.clone());
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 3);
        assert!(
            !admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(None, false),
                    std::slice::from_ref(&read)
                )
                .await
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[][..])
        );
        admission.cancel_exposure_retry_for_test();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(admission.exposure_retry_state(), (false, Some(1), 1));
        drop(admission);

        let keypair = Arc::new(DeviceKeypair::generate().expect("generate restart identity"));
        let mut profile_peer = peer_for_tombstone_test(peer);
        profile_peer.expose = vec![read];
        let shared = Arc::new(Shared {
            keypair,
            profile: Profile {
                device_key_path: root.join("restart-device.key"),
                listen_addr: None,
                rendezvous: None,
                audit_retention_ms: DEFAULT_AUDIT_RETENTION_MS,
                audit_max_rows: DEFAULT_AUDIT_MAX_ROWS,
                peers: vec![profile_peer],
            },
            store: Arc::clone(&store),
            roster: RosterAuthority::new(),
            local_membership: LocalMembershipAuthority::new(),
            catalog: CatalogClient::new(&root.join("missing-connection.json")),
            catalog_tx: new_catalog_watch(),
            active_peers: Default::default(),
            catalog_hub_wake: Default::default(),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: root.join("missing-connection.json"),
            own_module_id: "exposure-restart-test".to_string(),
            health: Arc::new(HealthState::default()),
            shutdown: CancellationToken::new(),
            catalog_parse_permits: new_catalog_parse_permits(),
            startup_buffer_budget: new_startup_buffer_budget(),
        });
        let (runtimes, _, _) = build_runtimes_with_control(shared);
        let restarted = Arc::clone(&runtimes[0].admission);
        assert_eq!(
            restarted.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[][..]),
            "startup must latch D∩S before local verification becomes reachable"
        );
        assert_eq!(restarted.exposure_retry_state(), (false, Some(1), 0));

        restarted.ensure_exposure_retry_worker();
        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(restarted.exposure_retry_state(), (false, None, 1));
        let committed = store.exposure_record(peer).unwrap().unwrap();
        assert_eq!(committed.org_grant_exposure, None);
        assert_eq!(committed.exposure_provenance, ExposureProvenance::Local);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn exposure_lost_cas_with_unreadable_winner_becomes_indeterminate() {
        let (root, store, admission, peer) = exposure_test_authority();
        let static_expose = vec![exposure_entry("mod", "read")];
        let winning = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("mod", "winner")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 1,
            authority_generation: 7,
        };
        let store_for_hook = Arc::clone(&store);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureCas, move || {
                assert!(store_for_hook
                    .exposure_compare_and_swap(peer, 0, &winning)
                    .expect("winning CAS"));
                store_for_hook.fault_hooks().arm(FaultPoint::ExposureRead);
            });

        assert!(
            !admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(
                        Some(vec![exposure_entry("mod", "stale")]),
                        true,
                    ),
                    &static_expose,
                )
                .await
        );
        let snapshot = admission.authority_snapshot();
        assert!(snapshot.exposure_indeterminate);
        assert_eq!(admission.exposure_retry_state().1, None);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn exposure_reconcile_cas_failure_restores_full_winning_snapshot() {
        let (root, store, admission, peer) = exposure_test_authority();
        let static_expose = vec![exposure_entry("mod", "read")];
        let winning = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("mod", "winner")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 1,
            authority_generation: 7,
        };
        let store_for_hook = Arc::clone(&store);
        let winning_for_hook = winning.clone();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureCas, move || {
                assert!(store_for_hook
                    .exposure_compare_and_swap(peer, 0, &winning_for_hook)
                    .expect("winning CAS"));
            });
        assert!(
            !admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(
                        Some(vec![exposure_entry("mod", "stale")]),
                        true,
                    ),
                    &static_expose,
                )
                .await
        );
        let snapshot = admission.authority_snapshot();
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            winning.org_grant_exposure.as_deref()
        );
        assert_eq!(snapshot.exposure_provenance, winning.exposure_provenance);
        assert_eq!(snapshot.exposure_generation, winning.exposure_generation);
        assert_eq!(snapshot.authority_generation, winning.authority_generation);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exposure_reconcile_lock_prevents_overlapping_latches() {
        let (root, store, admission, peer) = exposure_test_authority();
        let static_expose = vec![exposure_entry("mod", "read")];
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureCas, move || {
                entered_tx.send(()).expect("first reconcile entered CAS");
                release_rx.recv().expect("first reconcile released");
            });
        let first = {
            let admission = Arc::clone(&admission);
            let static_expose = static_expose.clone();
            tokio::spawn(async move {
                admission
                    .reconcile_exposure(
                        MemberExposureClaims::from_claim(
                            Some(vec![exposure_entry("mod", "first")]),
                            true,
                        ),
                        &static_expose,
                    )
                    .await
            })
        };
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("first reconcile must reach its durable phase");
        let mut second = {
            let admission = Arc::clone(&admission);
            let static_expose = static_expose.clone();
            tokio::spawn(async move {
                admission
                    .reconcile_exposure(
                        MemberExposureClaims::from_claim(
                            Some(vec![exposure_entry("mod", "second")]),
                            true,
                        ),
                        &static_expose,
                    )
                    .await
            })
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut second,)
                .await
                .is_err()
        );
        release_tx.send(()).expect("release first reconcile");
        assert!(first.await.expect("first reconcile task"));
        assert!(second.await.expect("second reconcile task"));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(vec![exposure_entry("mod", "second")])
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn restart_reload_reconstructs_exposure_from_durable_record() {
        // Write a durable exposure record, then create a fresh PeerAdmission
        // for the same peer (simulating a restart). The in-memory state must
        // match the durable record — NOT widened to static, NOT reset to 0.
        let (root, store, _admission, peer) = exposure_test_authority();
        let narrow = vec![exposure_entry("mod", "narrow")];
        let record = DurableExposureRecord {
            org_grant_exposure: Some(narrow.clone()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 7,
            authority_generation: 4,
        };
        store
            .exposure_record_set_for_test(peer, &record)
            .expect("seed durable exposure record");

        // Simulate restart: a fresh PeerAdmission for the same peer + store.
        let restarted = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            Some(narrow.as_slice())
        );
        assert_eq!(snapshot.exposure_provenance, ExposureProvenance::OrgGrant);
        assert_eq!(snapshot.exposure_generation, 7);
        assert_eq!(snapshot.authority_generation, 4);
        // The narrow capability is served; the static fallback is NOT widened
        // into. A static-only tool that is not in the narrow set is absent.
        assert!(snapshot
            .org_grant_exposure
            .as_deref()
            .unwrap()
            .contains(&narrow[0]));
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn restart_with_no_durable_record_uses_initial_state() {
        // A fresh peer with no durable record starts with the initial exposure
        // state (None / Local / exposure_generation = 0); the first reconcile
        // uses the static fallback as D0 with exposure_generation = 0 as the
        // CAS base. (authority_generation may be non-zero in test builds
        // because new_for_peer publishes a local verified roster entry under
        // cfg(test); the reload does not touch it when there is no durable
        // exposure record.)
        let (root, store, _admission, peer) = exposure_test_authority();
        assert!(store.exposure_record(peer).unwrap().is_none());
        let restarted = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        assert_eq!(snapshot.org_grant_exposure, None);
        assert_eq!(snapshot.exposure_provenance, ExposureProvenance::Local);
        assert_eq!(snapshot.exposure_generation, 0);
        // The exposure CAS base is 0: a first reconcile against a target uses
        // expected generation 0, proving the reload did not synthesize a
        // stale non-zero baseline from an absent row.
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn restart_reload_does_not_widen_narrow_exposure_to_static() {
        // A peer with a durable NARROW org-grant exposure restarts with the
        // narrow exposure, not the wider static fallback. The static fallback
        // contains a tool the org-grant does not; after restart that tool must
        // NOT be served (it is not in the durable record).
        let (root, store, _admission, peer) = exposure_test_authority();
        let static_only = exposure_entry("mod", "static_only");
        let org_tool = exposure_entry("mod", "org_tool");
        // Seed a durable narrow OrgGrant exposure that does NOT contain the
        // static-only tool.
        let record = DurableExposureRecord {
            org_grant_exposure: Some(vec![org_tool.clone()]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 3,
            authority_generation: 2,
        };
        store
            .exposure_record_set_for_test(peer, &record)
            .expect("seed narrow durable exposure");

        let restarted = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        // The narrow org-grant set governs; the static-only tool is absent.
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            Some(&[org_tool.clone()][..])
        );
        assert!(!snapshot
            .org_grant_exposure
            .as_deref()
            .unwrap()
            .contains(&static_only));
        assert_eq!(snapshot.exposure_generation, 3);
        assert_eq!(snapshot.authority_generation, 2);

        // Mutation check: the first post-restart reconcile against the SAME
        // narrow target is a no-change (skips the CAS, bumps no generation),
        // proving the reload installed the correct baseline rather than None.
        let commits_before = store.durable_transaction_commit_count();
        assert!(
            restarted
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![org_tool.clone()]), true),
                    &[static_only],
                )
                .await
        );
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before,
            "a no-change reconcile after restart must skip the CAS"
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn restart_reload_mutation_leaving_in_memory_at_none_widens_to_static() {
        // Mutation test (spec §9): if the restart reload is removed, a peer
        // with a durable narrow org-grant exposure restarts with in-memory
        // None (static fallback), which would WIDEN the effective set. This
        // test asserts the reload is in effect by checking the reloaded
        // snapshot equals the durable record. (Removing the reload in
        // new_for_peer_with_exposure turns this assertion red: the snapshot
        // would be None/Local/0/0 instead of the durable narrow set.)
        let (root, store, _admission, peer) = exposure_test_authority();
        let narrow = vec![exposure_entry("mod", "narrow")];
        let record = DurableExposureRecord {
            org_grant_exposure: Some(narrow.clone()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 5,
            authority_generation: 9,
        };
        store
            .exposure_record_set_for_test(peer, &record)
            .expect("seed durable exposure");
        let restarted = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        // These assertions fail if the reload is removed: without it the
        // snapshot is None/Local/0/0 (widened to static), not the durable
        // narrow set with its generations.
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            Some(narrow.as_slice())
        );
        assert_eq!(snapshot.exposure_provenance, ExposureProvenance::OrgGrant);
        assert_eq!(snapshot.exposure_generation, 5);
        assert_eq!(snapshot.authority_generation, 9);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn atomic_durability_crash_between_roster_and_exposure_is_fail_closed() {
        // Atomic durability (spec §6, round-2 C5/F-03): a crash between a
        // roster trust change and the exposure reconcile must leave a
        // fail-closed restart state — the effective exposure is the last
        // durable record, NEVER widened to the static fallback.
        //
        // Ordering argument: the roster transition is co-committed with the
        // exposure projection in ONE transaction (roster_commit_with_exposure),
        // so the durable exposure row always accompanies the roster state. The
        // exposure reconcile runs AFTER the roster commit and updates the
        // exposure via the CAS if the claim changes it. A crash after the
        // roster commit but before the reconcile completes leaves the durable
        // exposure record at the last consistent (carried-forward) value. On
        // restart, the reload reconstructs that durable record — the peer
        // serves the last durable exposure, not the static fallback.
        let (root, store, _admission, peer) = exposure_test_authority();

        // Seed a durable NARROW org-grant exposure (the last consistent state).
        let narrow = vec![exposure_entry("mod", "narrow")];
        let seed = DurableExposureRecord {
            org_grant_exposure: Some(narrow.clone()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 2,
            authority_generation: 1,
        };
        store
            .exposure_record_set_for_test(peer, &seed)
            .expect("seed narrow durable exposure");

        // Co-commit a roster transition (Member → verified) with the exposure
        // projection carried forward. This is the durable roster commit; the
        // exposure reconcile that would update the exposure has NOT run yet.
        let entry = test_org_member_entry(1, unix_now_ms());
        let (committed_entry, carried) = store
            .roster_commit_with_exposure(peer, entry)
            .expect("co-commit roster + exposure");
        assert_eq!(carried.org_grant_exposure, Some(narrow.clone()));
        assert_eq!(carried.exposure_generation, 2);
        assert!(committed_entry.effective_verified());

        // Simulate a crash BEFORE the exposure reconcile: do NOT call
        // reconcile_exposure. The durable state is roster=verified +
        // exposure=narrow (carried forward). Now restart.
        let restarted = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        // The restart state is fail-closed: the narrow durable exposure is
        // reconstructed, NOT widened to the static fallback. The static
        // fallback tool is absent.
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            Some(narrow.as_slice())
        );
        assert_eq!(snapshot.exposure_provenance, ExposureProvenance::OrgGrant);
        assert_eq!(snapshot.exposure_generation, 2);
        assert_eq!(snapshot.authority_generation, 1);
        // The co-commit guaranteed the exposure row accompanies the roster
        // state durably; the reload found it.
        let durable = store.exposure_record(peer).unwrap().unwrap();
        assert_eq!(durable.org_grant_exposure, Some(narrow.clone()));
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn co_commit_seeds_initial_exposure_row_with_roster_transition() {
        // When a roster transition occurs and NO exposure row exists yet, the
        // co-commit seeds an initial exposure row (None / Local / 0 / 0) in
        // the same transaction. This guarantees a restart never finds a
        // roster entry without a paired exposure projection.
        let (root, store, _admission, peer) = exposure_test_authority();
        assert!(store.exposure_record(peer).unwrap().is_none());
        let entry = test_org_member_entry(1, unix_now_ms());
        let (_committed, carried) = store
            .roster_commit_with_exposure(peer, entry)
            .expect("co-commit seeds exposure row");
        assert_eq!(carried.org_grant_exposure, None);
        assert_eq!(carried.exposure_provenance, ExposureProvenance::Local);
        assert_eq!(carried.exposure_generation, 0);
        assert_eq!(carried.authority_generation, 0);
        // The exposure row now exists durably alongside the roster entry.
        let durable = store.exposure_record(peer).unwrap().unwrap();
        assert_eq!(durable.org_grant_exposure, None);
        assert_eq!(durable.exposure_generation, 0);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn exposure_only_update_bumps_both_generations_in_one_cas() {
        // Exposure-only atomicity (spec §6): an in-org Some→Some change where
        // the roster_entry is UNCHANGED bumps both authority_generation and
        // exposure_generation together in the single CAS transaction. A
        // no-change reconcile bumps neither and skips the CAS.
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let static_expose = vec![read.clone()];

        // First reconcile: establish an OrgGrant exposure {read}.
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![read.clone()]), true),
                    &static_expose,
                )
                .await
        );
        let after_first = admission.authority_snapshot();
        assert_eq!(
            after_first.org_grant_exposure.as_deref(),
            Some(std::slice::from_ref(&read))
        );
        let first_exposure_gen = after_first.exposure_generation;
        let first_authority_gen = after_first.authority_generation;
        assert_eq!(first_exposure_gen, 1);

        // Exposure-only widening: {read} → {read, write}. The roster_entry is
        // unchanged; both generations bump together in the CAS.
        let commits_before_widen = store.durable_transaction_commit_count();
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![read.clone(), write.clone()]), true),
                    &static_expose,
                )
                .await
        );
        let after_widen = admission.authority_snapshot();
        assert_eq!(
            after_widen.org_grant_exposure.as_deref(),
            Some(&[read.clone(), write.clone()][..])
        );
        assert_eq!(after_widen.exposure_generation, first_exposure_gen + 1);
        assert_eq!(after_widen.authority_generation, first_authority_gen + 1);
        // Exactly one durable transaction was committed for the change.
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before_widen + 1
        );
        // The durable record carries both bumped generations together.
        let durable = store.exposure_record(peer).unwrap().unwrap();
        assert_eq!(durable.exposure_generation, first_exposure_gen + 1);
        assert_eq!(durable.authority_generation, first_authority_gen + 1);

        // No-change reconcile: reassert {read, write}. Skips the CAS; neither
        // generation bumps; no durable transaction.
        let commits_before_reassert = store.durable_transaction_commit_count();
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![read.clone(), write.clone()]), true),
                    &static_expose,
                )
                .await
        );
        let after_reassert = admission.authority_snapshot();
        assert_eq!(after_reassert.exposure_generation, first_exposure_gen + 1);
        assert_eq!(after_reassert.authority_generation, first_authority_gen + 1);
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before_reassert
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn restart_after_exposure_only_change_uses_bumped_generations_as_cas_base() {
        // After an exposure-only change bumps both generations, a restart
        // reloads the bumped generations so the first post-restart reconcile
        // compares against the correct persisted baseline (no permanent CAS
        // failure, no stale retry against a reused generation).
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let static_expose = vec![read.clone()];

        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![read.clone()]), true),
                    &static_expose,
                )
                .await
        );
        assert!(
            admission
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![read.clone(), write.clone()]), true),
                    &static_expose,
                )
                .await
        );
        let before_restart = admission.authority_snapshot();
        assert_eq!(before_restart.exposure_generation, 2);

        // Restart: the reload reconstructs the bumped generation.
        let restarted = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let reloaded = restarted.authority_snapshot();
        assert_eq!(reloaded.exposure_generation, 2);
        assert_eq!(
            reloaded.org_grant_exposure.as_deref(),
            Some(&[read.clone(), write.clone()][..])
        );

        // A post-restart no-change reconcile against the same target skips the
        // CAS (proving the reload installed the correct baseline). A widening
        // reconcile advances from the reloaded generation (no stale-base CAS
        // failure).
        let commits_before = store.durable_transaction_commit_count();
        assert!(
            restarted
                .reconcile_exposure(
                    MemberExposureClaims::from_claim(Some(vec![read.clone(), write.clone()]), true),
                    &static_expose,
                )
                .await
        );
        assert_eq!(store.durable_transaction_commit_count(), commits_before);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn checked_generation_increment_refuses_the_terminal_value() {
        assert_eq!(
            PeerAdmission::checked_generation_increment(u64::MAX, "test_generation"),
            None
        );
        assert_eq!(
            PeerAdmission::checked_generation_increment(u64::MAX - 1, "test_generation"),
            Some(u64::MAX)
        );
    }

    #[tokio::test]
    async fn session_generation_overflow_fences_the_peer_instead_of_wrapping() {
        let harness = Harness::new(&[]).await;
        {
            let mut state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            state.session_generation = u64::MAX;
        }
        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_none());
        assert!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .session
                .as_ref()
                .is_some_and(|session| session.fence.is_cancelled()),
            "a terminal session generation must fence the current session"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn final_start_denies_removed_capability_through_cas_exhaustion_window() {
        let harness = Harness::new(&[]).await;
        let read = exposure_entry("remote", "read");
        let write = exposure_entry("remote", "mutate");
        harness
            .store
            .exposure_record_set_for_test(
                harness.peer_public,
                &DurableExposureRecord {
                    org_grant_exposure: Some(vec![write.clone()]),
                    exposure_provenance: ExposureProvenance::OrgGrant,
                    exposure_generation: 3,
                    authority_generation: 5,
                },
            )
            .expect("seed broad durable exposure");
        let admission = PeerAdmission::new_for_peer_with_exposure(
            Arc::clone(&harness.store),
            harness.peer_public,
            Arc::clone(&harness.health),
            "peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
        let (generation, _, _) = admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .expect("bind exposure test session");
        let slot = PeerLinkHandle::with_session(harness.handle.clone());
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(admission.final_install(
            generation,
            &slot,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));
        let mut peer = peer_for_tombstone_test(harness.peer_public);
        peer.expose = vec![read.clone()];
        let before = admission.authority_snapshot();
        let allowed = admission
            .final_start(&peer, CallSurfaceKind::Tool, "remote", "mutate", &before)
            .expect("durable D initially exposes mutate");
        drop(allowed);

        harness
            .store
            .fault_hooks()
            .arm_times(FaultPoint::ExposureCas, 3);
        assert!(
            !admission
                .reconcile_exposure(MemberExposureClaims::from_claim(None, false), &[read])
                .await
        );
        let narrowed = admission.authority_snapshot();
        assert!(admission
            .final_start(&peer, CallSurfaceKind::Tool, "remote", "mutate", &before,)
            .is_none());
        assert!(admission
            .final_start(&peer, CallSurfaceKind::Tool, "remote", "mutate", &narrowed,)
            .is_none());
        assert_eq!(narrowed.org_grant_exposure.as_deref(), Some(&[][..]));
        admission.cancel_exposure_retry_for_test();
        harness.cleanup();
    }

    #[tokio::test]
    async fn final_start_rechecks_current_exposure_and_allows_running_calls_to_finish() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let snapshot = harness.admission.authority_snapshot();
        let running = harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "mutate",
                &snapshot,
            )
            .expect("the exposed call starts under the original authority");

        assert!(harness
            .admission
            .set_org_grant_exposure(Some(Vec::new()), ExposureProvenance::OrgGrant));
        assert!(
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Tool,
                    "remote",
                    "mutate",
                    &snapshot,
                )
                .is_none(),
            "a call authorized before withdrawal must fail the final-start fence"
        );
        assert_eq!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .inbound_dispatches,
            1,
            "the already-running call remains admitted"
        );
        drop(running);
        assert_eq!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .inbound_dispatches,
            0
        );
        harness.cleanup();
    }

    /// A suspended node loses EVERY capability at once.
    ///
    /// This is the invariant behind the F7 fence, and it is deliberately ONE test
    /// rather than one per call site. The fence is read at roughly twenty
    /// production sites and they SHADOW EACH OTHER: neutering any single read
    /// leaves the whole suite green, while forcing the predicate true at the
    /// authority fails it (see the note on `LocalMembershipAuthority::gate`).
    /// Twenty tests would pin twenty call sites; the property that actually
    /// matters is that no capability survives the suspension.
    ///
    /// It matters because these sites guard DISTINCT capabilities rather than
    /// rechecking one window. A partial fence is not a narrower fence -- it is a
    /// node that has lost some powers and kept others, which is a state the
    /// design never describes and nothing else would notice.
    #[tokio::test]
    async fn a_suspended_node_loses_every_capability_at_once() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        drop(session);
        let snapshot = harness.admission.authority_snapshot();
        let local = || harness.admission.local_membership.gate();

        // Each closure exercises a DIFFERENT standalone read of the fence.
        let inbound_permit = |gen: u64| {
            harness
                .admission
                .inbound_permit_with_local_generation(
                    snapshot.session_generation,
                    snapshot.authority_generation,
                    gen,
                )
                .is_some()
        };
        let outbound_facts = || harness.admission.pure_facts().is_some();
        let exact_session = || {
            harness
                .admission
                .current_exact_session(snapshot.session_generation)
                .is_some()
        };
        // Acquire the permit BEFORE the downgrade and dispatch AFTER it. Taking
        // it afterwards would be shadowed: `inbound_permit` refuses first, so
        // `admit_dispatch`'s own read of the fence is never reached and the
        // assertion would pass without exercising it -- the same shadowing this
        // test exists to describe, reproduced inside the test itself. It is also
        // the realistic ordering: a permit taken while healthy, dispatched after
        // the suspension lands.
        let held_permit = harness
            .admission
            .inbound_permit_with_local_generation(
                snapshot.session_generation,
                snapshot.authority_generation,
                local().generation,
            )
            .expect("a permit must be available before the downgrade");

        // Positive control: every capability is available while membership holds.
        // Without it the refusals below are satisfied by an authority that refuses
        // everything, which is a dead node rather than a fenced one.
        assert!(inbound_permit(local().generation), "inbound permit before");
        assert!(outbound_facts(), "outbound facts before");
        assert!(exact_session(), "exact session before");
        assert!(
            !harness.admission.membership_refused(),
            "membership must not read as refused before the downgrade"
        );

        let suspended = harness
            .admission
            .local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                },
                false,
            )
            .expect("the downgrade advances a generation");

        // ALL of them, not any of them. Each assertion names its capability so a
        // partial failure says which power survived rather than just "false".
        assert!(
            !inbound_permit(suspended),
            "a suspended node must not admit an inbound permit"
        );
        assert!(
            !outbound_facts(),
            "a suspended node must not resolve outbound session facts"
        );
        assert!(
            !exact_session(),
            "a suspended node must not resolve an exact session"
        );
        // Dispatch is refused too. Honest scope note: `admit_dispatch` compares
        // BOTH the fence and the local generation, and `latch_downgrade` advances
        // the generation, so the generation term trips first and shadows the
        // fence read here. Mutation-checked and confirmed -- neutering
        // `local.allows_new` inside `admit_dispatch` leaves this green. The
        // assertion is kept because losing dispatch is part of the invariant, but
        // it does NOT fence that particular read, and claiming otherwise would be
        // the shadowing this test exists to describe.
        assert!(
            held_permit.admit_dispatch().is_none(),
            "a permit acquired before the suspension must not still admit dispatch \
             after it"
        );
        assert!(
            harness.admission.membership_refused(),
            "a suspended node must report membership as refused"
        );

        // And all of them come back together. A capability that stays dark after
        // the grant is restored is the same defect mirrored.
        let restored = harness
            .admission
            .local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
            })
            .expect("restoring membership advances a generation");
        assert!(inbound_permit(restored), "inbound permit after restore");
        assert!(outbound_facts(), "outbound facts after restore");
        assert!(exact_session(), "exact session after restore");
        assert!(
            harness
                .admission
                .inbound_permit_with_local_generation(
                    snapshot.session_generation,
                    snapshot.authority_generation,
                    restored,
                )
                .and_then(|permit| permit.admit_dispatch())
                .is_some(),
            "dispatch after restore"
        );
        assert!(
            !harness.admission.membership_refused(),
            "membership must not read as refused after the restore"
        );

        harness.cleanup();
    }

    /// Fence every term of the PURE-FACTS conjunction individually.
    ///
    /// Fourth of the sibling conjunctions, and the one on the ORIGIN side: it
    /// decides whether this daemon's own outbound call may resolve session facts
    /// at all. Only the session fence was covered -- the other three were reached
    /// through it by a single quiescence test, so the sweep found 1 of 4.
    ///
    /// The gap that matters is the pair the outbound path relies on. A call whose
    /// facts resolve after our own membership has been suspended, or after the
    /// peer has been tombstoned, is a request sent under authority that no longer
    /// holds -- the outbound twin of admitting an inbound call, and unlike the
    /// inbound gates there is no second checkpoint behind it.
    #[tokio::test]
    async fn pure_facts_fences_each_term_of_its_conjunction() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        drop(session);

        let resolves = || harness.admission.pure_facts().is_some();

        // Positive control: without it every refusal below is satisfied by an
        // authority that resolves nothing.
        assert!(
            resolves(),
            "the unmodified authority must resolve pure facts, or no refusal below \
             means anything"
        );

        // The two peer-state flags, each set and restored, with the re-resolve
        // proving the other three terms stayed satisfied.
        type StateFlag = (&'static str, fn(&mut PeerAdmissionState, bool));
        let flags: [StateFlag; 2] = [
            ("tombstoned", |s, v| s.tombstoned = v),
            ("membership_latched", |s, v| s.membership_latched = v),
        ];
        for (name, set) in flags {
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                true,
            );
            assert!(
                !resolves(),
                "pure facts must not resolve when `{name}` alone is unsatisfied"
            );
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                false,
            );
            assert!(
                resolves(),
                "clearing `{name}` must resolve again -- otherwise the refusal above \
                 came from some OTHER unsatisfied term and proved nothing"
            );
        }

        // The local membership gate: this node's own org standing, a different
        // authority from the peer flags above. This conjunction reads no local
        // generation, so the downgrade is the only thing under test.
        harness
            .admission
            .local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                },
                false,
            )
            .expect("the local membership downgrade advances a generation");
        assert!(
            !resolves(),
            "pure facts must not resolve once this node's own membership stops \
             admitting new work -- an outbound call resolved here would be sent \
             under authority that no longer holds"
        );

        // Restore strictly newer on both monotonic axes: an entry carrying
        // `membership_epoch: None` over `Some(9)` is SILENTLY refused as stale
        // (`None < Some(_)`) and returns the unchanged generation, which would
        // leave the gate shut and fail the final case for the wrong reason.
        harness
            .admission
            .local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
            })
            .expect("restoring local membership advances a generation");
        assert!(resolves(), "restored local membership must resolve again");

        // The session fence is one-way, so it runs last and carries no restore.
        // This is the one term the existing quiescence test already covered.
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session
            .as_ref()
            .expect("the harness installed a session")
            .fence
            .cancel();
        assert!(
            !resolves(),
            "a cancelled session fence must stop pure facts resolving"
        );

        harness.cleanup();
    }

    /// Fence every term of the EXACT-SESSION conjunction individually.
    ///
    /// Third of the three sibling conjunctions found by the same effect-deletion
    /// sweep, and the last still unfenced: all six terms were individually
    /// neuterable with the whole workspace green.
    ///
    /// Lower stakes than the two admission gates -- this one decides whether an
    /// ORIGIN watermark frame is published on an exact session after a mutating
    /// settle, not whether a peer's call is admitted. But its mutation-gate term
    /// appears in no other conjunction, so nothing else can shadow-cover it, and
    /// a watermark published on a session whose gate has closed is a frame sent
    /// under authority that no longer holds.
    #[tokio::test]
    async fn current_exact_session_fences_each_term_of_its_conjunction() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let generation = harness.admission.authority_snapshot().session_generation;
        drop(session);

        let exact = || {
            harness
                .admission
                .current_exact_session(generation)
                .is_some()
        };

        // Positive control: without it every refusal below is satisfied by an
        // authority that resolves nothing.
        assert!(
            exact(),
            "the unmodified authority must resolve an exact session, or no refusal \
             below means anything"
        );

        // A generation that does not match the installed session, which is the
        // only term expressible through the argument rather than through state.
        assert!(
            harness
                .admission
                .current_exact_session(generation.wrapping_add(1))
                .is_none(),
            "a superseded generation alone must refuse the exact session"
        );

        // State flags, each set and restored, with the re-resolve proving the
        // other five terms stayed satisfied.
        type StateFlag = (&'static str, fn(&mut PeerAdmissionState, bool));
        let flags: [StateFlag; 2] = [
            ("tombstoned", |s, v| s.tombstoned = v),
            ("membership_latched", |s, v| s.membership_latched = v),
        ];
        for (name, set) in flags {
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                true,
            );
            assert!(
                !exact(),
                "the exact session must refuse when `{name}` alone is unsatisfied"
            );
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                false,
            );
            assert!(
                exact(),
                "clearing `{name}` must resolve again -- otherwise the refusal above \
                 came from some OTHER unsatisfied term and proved nothing"
            );
        }

        // The mutation gate. Unique to this conjunction, so no other test can
        // reach it incidentally.
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .gate = MutationGateState::Closed("drained for the test".into());
        assert!(
            !exact(),
            "a closed mutation gate alone must refuse the exact session"
        );
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .gate = MutationGateState::Open;
        assert!(exact(), "reopening the mutation gate must resolve again");

        // The local membership gate, a separate authority. This conjunction does
        // NOT read a local generation, so unlike the two admission gates the
        // downgrade is the only thing under test here.
        harness
            .admission
            .local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                },
                false,
            )
            .expect("the local membership downgrade advances a generation");
        assert!(
            !exact(),
            "a local membership that no longer admits new work must refuse"
        );

        // Restore strictly newer on both monotonic axes: an entry carrying
        // `membership_epoch: None` over `Some(9)` is SILENTLY refused as stale
        // (`None < Some(_)`) and returns the unchanged generation, which would
        // leave the gate shut and fail the final case for the wrong reason.
        harness
            .admission
            .local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
            })
            .expect("restoring local membership advances a generation");
        assert!(exact(), "restored local membership must resolve again");

        // The session fence is one-way, so it runs last and carries no restore.
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session
            .as_ref()
            .expect("the harness installed a session")
            .fence
            .cancel();
        assert!(
            !exact(),
            "a cancelled session fence must refuse the exact session"
        );

        harness.cleanup();
    }

    /// Fence every term of the INBOUND PERMIT conjunction individually.
    ///
    /// This is the sibling of the final-start fence below, and the same
    /// effect-deletion sweep found the same shape here: replacing any single
    /// term so the guard never fires left 8 of 9 undetected. It is the FIRST
    /// gate on an inbound call (`runtime.rs` peer-session receive path), where
    /// final-start is the last, so a term unfenced here admits work that the
    /// later gate may then wave through on a snapshot this permit produced.
    ///
    /// `membership_latched` is independently fenceable here, unlike in
    /// final-start where `effective_verified_locked` implies it -- this
    /// conjunction does not consult effective-verified at all.
    #[tokio::test]
    async fn inbound_permit_fences_each_term_of_its_conjunction() {
        let mut harness = Harness::new(&[]).await;
        // The session is held only so the authority has one installed; this
        // conjunction reads it through the admission state rather than directly.
        let (_session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let base = harness.admission.authority_snapshot();
        let local_generation = harness.admission.local_membership.gate().generation;

        let permits = |snapshot: &AuthoritySnapshot, local_gen: u64| {
            harness
                .admission
                .inbound_permit_with_local_generation(
                    snapshot.session_generation,
                    snapshot.authority_generation,
                    local_gen,
                )
                .is_some()
        };

        // Positive control: without it every refusal below is satisfied by an
        // authority that refuses everything.
        assert!(
            permits(&base, local_generation),
            "the unmodified authority must permit, or no refusal below means anything"
        );

        // The three generation terms, each drifted alone.
        let mut drifted = base.clone();
        drifted.authority_generation = drifted.authority_generation.wrapping_add(1);
        assert!(
            !permits(&drifted, local_generation),
            "a drifted authority generation alone must refuse the permit"
        );

        let mut drifted = base.clone();
        drifted.session_generation = drifted.session_generation.wrapping_add(1);
        assert!(
            !permits(&drifted, local_generation),
            "a drifted session generation alone must refuse the permit"
        );

        assert!(
            !permits(&base, local_generation.wrapping_add(1)),
            "a drifted local membership generation alone must refuse the permit"
        );

        // The state flags, each set and restored, with the re-permit proving the
        // other eight terms stayed satisfied.
        type StateFlag = (&'static str, fn(&mut PeerAdmissionState, bool));
        let flags: [StateFlag; 3] = [
            ("tombstoned", |s, v| s.tombstoned = v),
            ("membership_latched", |s, v| s.membership_latched = v),
            ("exposure_indeterminate", |s, v| {
                s.exposure_indeterminate = v
            }),
        ];
        for (name, set) in flags {
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                true,
            );
            assert!(
                !permits(&base, local_generation),
                "the permit must refuse when `{name}` alone is unsatisfied"
            );
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                false,
            );
            assert!(
                permits(&base, local_generation),
                "clearing `{name}` must re-permit -- otherwise the refusal above \
                 came from some OTHER unsatisfied term and proved nothing"
            );
        }

        // The local membership gate, a different authority from the flags above.
        // The permit call carries the POST-downgrade generation so that
        // `allows_new` is the only unsatisfied term rather than generation drift.
        let latched = harness
            .admission
            .local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                },
                false,
            )
            .expect("the local membership downgrade advances a generation");
        assert!(
            !permits(&base, latched),
            "the permit must refuse once local org membership stops admitting new \
             work, with the CURRENT local generation so that `allows_new` is the \
             only unsatisfied term"
        );

        // Restore, strictly newer on both monotonic axes: an entry carrying
        // `membership_epoch: None` over `Some(9)` is SILENTLY refused as stale
        // (`None < Some(_)`) and returns the unchanged generation, which would
        // leave the gate shut and fail the cases below for the wrong reason.
        let restored = harness
            .admission
            .local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
            })
            .expect("restoring local membership advances a generation");
        assert!(
            permits(&base, restored),
            "local membership restored, so the conjunction permits again"
        );

        // The two cancellation terms. Both are one-way, so testing one leaves the
        // other permanently unsatisfied and its own case would prove nothing --
        // the first sweep of this test caught exactly that, with the tombstone
        // token surviving because the session fence had already been cancelled.
        // The token is restored by REPLACEMENT rather than by clearing, which is
        // what production does when membership recovers.
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstone_token
            .cancel();
        assert!(
            !permits(&base, restored),
            "the permit must refuse once the tombstone token is cancelled"
        );
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstone_token = CancellationToken::new();
        assert!(
            permits(&base, restored),
            "a fresh tombstone token must re-permit -- otherwise the refusal above \
             came from some OTHER term"
        );

        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session
            .as_ref()
            .expect("the harness installed a session")
            .fence
            .cancel();
        assert!(
            !permits(&base, restored),
            "the permit must refuse once the session fence is cancelled"
        );

        harness.cleanup();
    }

    /// Fence EVERY term of the final-start conjunction individually.
    ///
    /// This is the admission gate: the last point at which a peer's call is
    /// checked against current authority before it dispatches. It is a ten-term
    /// conjunction, and COVERAGE OF A CONJUNCTION IS NOT COVERAGE OF ITS TERMS --
    /// the existing tests reach it through whichever term happens to trip first,
    /// so every other term is standing behind that one. Effect-deletion proved
    /// it: replacing ANY of the ten with `false`, one at a time, left the entire
    /// workspace green. Ten independently deletable terms on the security fence.
    ///
    /// The shape that fixes it is one case per term, each flipping ONLY its own
    /// term with all nine others satisfied, so the guard under test is the one
    /// that refuses. The restore-and-readmit assertion after each case is what
    /// proves that: if the rest of the conjunction were not satisfied, the
    /// readmit would fail and the refusal above it would have proved nothing.
    #[tokio::test]
    async fn final_start_fences_each_term_of_the_admission_conjunction() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let snapshot = harness.admission.authority_snapshot();

        let admits = |snapshot: &AuthoritySnapshot| {
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Tool,
                    "remote",
                    "mutate",
                    snapshot,
                )
                .is_some()
        };

        // The positive control. Without it every refusal below is satisfied by an
        // authority that refuses everything.
        assert!(
            admits(&snapshot),
            "the unmodified authority must admit, or no refusal below means anything"
        );

        // Terms carried on the durable admission state. Each is set, checked, and
        // restored, with the readmit proving the other nine stayed satisfied.
        type StateTerm = (
            &'static str,
            fn(&mut PeerAdmissionState),
            fn(&mut PeerAdmissionState),
        );
        let state_terms: [StateTerm; 5] = [
            (
                "tombstoned",
                |s| s.tombstoned = true,
                |s| s.tombstoned = false,
            ),
            (
                "membership_latched",
                |s| s.membership_latched = true,
                |s| s.membership_latched = false,
            ),
            (
                "exposure_indeterminate",
                |s| s.exposure_indeterminate = true,
                |s| s.exposure_indeterminate = false,
            ),
            (
                "authority_generation drift",
                |s| s.authority_generation = s.authority_generation.wrapping_add(1),
                |s| s.authority_generation = s.authority_generation.wrapping_sub(1),
            ),
            ("effective_verified", |s| s.roster_entry = None, |_| {}),
        ];

        for (name, break_term, restore_term) in state_terms {
            let saved = {
                let mut state = harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned");
                let saved = state.roster_entry.clone();
                break_term(&mut state);
                saved
            };
            assert!(
                !admits(&snapshot),
                "final start must refuse when `{name}` alone is unsatisfied"
            );
            {
                let mut state = harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned");
                restore_term(&mut state);
                state.roster_entry = saved;
            }
            assert!(
                admits(&snapshot),
                "restoring `{name}` must readmit -- otherwise the refusal above \
                 was produced by some OTHER unsatisfied term and proved nothing"
            );
        }

        // The snapshot-side indeterminate flag is a separate term from the state
        // one: a caller holding a snapshot taken during an indeterminate window
        // must be refused even after the authority itself recovers.
        let mut stale = snapshot.clone();
        stale.exposure_indeterminate = true;
        assert!(
            !admits(&stale),
            "final start must refuse a snapshot taken while exposure was indeterminate"
        );

        // A snapshot whose session generation no longer matches the installed
        // session: the session-validity term, independent of every flag above.
        let mut stale = snapshot.clone();
        stale.session_generation = stale.session_generation.wrapping_add(1);
        assert!(
            !admits(&stale),
            "final start must refuse a snapshot from a superseded session"
        );

        // The local-membership generation term, which fences a snapshot taken
        // before a local membership change even when the gate still allows new
        // sessions.
        let mut stale = snapshot.clone();
        stale.local_membership_generation = stale.local_membership_generation.wrapping_add(1);
        assert!(
            !admits(&stale),
            "final start must refuse a snapshot from a superseded local membership generation"
        );

        // The LOCAL membership gate, which is a different authority from every
        // term above: those live on this peer's admission state, this one is the
        // node's own org standing. `latch_downgrade` publishes a non-verified
        // entry, which clears `allows_new` on the shared authority.
        //
        // The snapshot carries the POST-downgrade generation deliberately, so
        // the generation term is satisfied and `allows_new` is the only term
        // left to refuse. Without that, this case would be fenced by generation
        // drift and would prove nothing about the gate itself.
        let local_membership = Arc::clone(&harness.admission.local_membership);
        let latched = local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                },
                false,
            )
            .expect("the local membership downgrade advances a generation");
        let mut after_downgrade = snapshot.clone();
        after_downgrade.local_membership_generation = latched;
        assert!(
            !admits(&after_downgrade),
            "final start must refuse once local org membership no longer admits \
             new work, with a snapshot carrying the CURRENT local generation so \
             that `allows_new` is the only unsatisfied term"
        );

        // Restore local membership, both to prove the refusal above was the gate
        // rather than something incidental, and to leave a satisfied conjunction
        // for the final case.
        //
        // The restore must be strictly NEWER on both monotonic axes. A restore
        // carrying `membership_epoch: None` is silently refused as stale, because
        // `None < Some(9)` under Option ordering, and the publish then returns the
        // unchanged generation rather than an error -- so the gate would stay shut
        // and the final case below would fail for a reason that has nothing to do
        // with the tombstone token.
        let restored_generation = local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
            })
            .expect("restoring local membership advances a generation");
        let mut restored = snapshot.clone();
        restored.local_membership_generation = restored_generation;

        // The cancelled-tombstone-token term. Cancellation is one-way, so this
        // case runs last and carries no readmit.
        assert!(
            admits(&restored),
            "local membership restored, so the conjunction admits again before \
             the final case"
        );
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstone_token
            .cancel();
        assert!(
            !admits(&restored),
            "final start must refuse once the tombstone token is cancelled"
        );

        harness.cleanup();
    }

    #[tokio::test]
    async fn final_start_full_conjunction_rejects_current_capability_with_matching_generation() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let snapshot = harness.admission.authority_snapshot();
        {
            let mut state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            // This models the fail-closed in-memory narrowing window. The
            // capability changes before its generation is published, so the
            // membership check must not be the only final-start predicate.
            state.org_grant_exposure = Some(Vec::new().into());
            assert_eq!(state.authority_generation, snapshot.authority_generation);
        }
        assert!(
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Tool,
                    "remote",
                    "mutate",
                    &snapshot,
                )
                .is_none(),
            "final-start must re-read capability membership, not reuse the captured snapshot"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn inbound_permit_fences_a_stale_authority_generation() {
        let harness = Harness::new(&[]).await;
        let snapshot = harness.admission.authority_snapshot();
        let permit = harness
            .admission
            .inbound_permit(snapshot.session_generation, snapshot.authority_generation)
            .expect("the original authority admits the call");
        assert!(harness
            .admission
            .set_org_grant_exposure(Some(Vec::new()), ExposureProvenance::OrgGrant));
        assert!(
            permit.admit_dispatch().is_none(),
            "the early dispatch permit must reject a stale authority generation"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn org_grant_only_module_is_admitted_by_the_production_forwarder() {
        let harness = Harness::new(&[]).await;
        let own_key = DeviceKeypair::generate().expect("test key generation");
        let peer_profile = Profile::parse(
            &format!(
                r#"{{
                    "device_key_path": "/tmp/fed-test.key",
                    "peers": [{{
                        "name": "org-only-peer",
                        "public_key_hex": "{}",
                        "expose": [],
                        "bind_identity": {{"project_root":".","harness":"h","session":"s"}}
                    }}]
                }}"#,
                harness.peer_public.to_hex()
            ),
            own_key.public(),
        )
        .expect("org-only peer profile parses");
        let peer = peer_profile
            .peers
            .into_iter()
            .next()
            .expect("profile contains one peer");
        let exposure = vec![ExposeEntry::Tool {
            module: "org-only".to_string(),
            tool: "read".to_string(),
        }];
        assert!(harness
            .admission
            .set_org_grant_exposure(Some(exposure), ExposureProvenance::OrgGrant,));
        let dispatch = Arc::new(CountingPureDispatch {
            calls: AtomicUsize::new(0),
        });
        let (out, mut incoming) = mpsc::channel(2);
        let forwarder = Forwarder::with_execution_budget_and_authority(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            ExecutionBudget::new(1),
            Duration::from_secs(30),
            false,
            u64::MAX,
            Some(Arc::clone(&harness.admission)),
            out,
        );
        forwarder
            .on_call(
                &peer,
                InboundCall {
                    effect: EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: 91_001,
                    },
                    module: "org-only".to_string(),
                    surface: CallSurface::Tool,
                    mutating: None,
                    confirmed_watermark: None,
                    peer_mgmt_v1: false,
                    authority_snapshot: harness.admission.authority_snapshot(),
                    deadline_ms: 5_000,
                    body: br#"{"name":"read","arguments":{}}"#.to_vec(),
                },
            )
            .await;
        assert_eq!(
            incoming.recv().await.expect("forwarder response").kind,
            "response"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        forwarder.shutdown();
        harness.cleanup();
    }

    #[tokio::test]
    async fn hard_capacity_stays_drained_when_no_body_is_compactable() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        harness
            .admission
            .configure_origin_send_log_capacity_for_test(100, 60, 10);
        {
            let mut state = harness.admission.state.lock().unwrap();
            state.origin_send_log.recorded_body_bytes = 100;
            assert_eq!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy)
            );
        }
        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission,)
                .await
        );
        assert!(
            harness
                .admission
                .state
                .lock()
                .unwrap()
                .origin_send_log
                .drained
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn send_log_capacity_snapshot_uses_logical_body_bytes() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 77_002,
        };
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &harness.negotiated.peer_ledger_epoch,
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", b"logical")
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        assert_eq!(
            harness
                .store
                .send_log_capacity_snapshot(&harness.peer_fp)
                .unwrap()
                .recorded_body_bytes,
            7
        );
        let compacted = harness
            .store
            .send_log_compact(&harness.peer_fp, &harness.negotiated.peer_ledger_epoch, 1)
            .unwrap();
        assert_eq!(compacted.released_body_bytes, 7);
        assert_eq!(
            harness
                .store
                .send_log_capacity_snapshot(&harness.peer_fp)
                .unwrap()
                .recorded_body_bytes,
            0,
            "NULLing a body releases logical capacity without a SQLite VACUUM"
        );
        harness.cleanup();
    }
}
