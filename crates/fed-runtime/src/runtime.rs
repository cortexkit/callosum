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

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex as StdMutex, RwLock as StdRwLock, Weak,
    },
    time::{Duration, Instant},
};

#[cfg(test)]
use fed_core::frame::encode_frame;
#[cfg(test)]
use fed_core::session::effect_status_header;

use cortexkit_store::StoreError;
use fed_core::time::now_ms as unix_now_ms;
use fed_core::{
    catalog::{
        build_snapshot_with_exposure, CatalogNegotiation, RemoteModule, WireExecutionMode,
        WireOpKind,
    },
    frame::{
        CallFrameKind, CallSurface, EffectRef, EffectStatusKind, FedFrame, FedHeader,
        HelloAnnouncement, KeyRecord, KeyRecordSeen, MAX_CATALOG_BODY_BYTES,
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
        LocalTombstoneRecord, RegistryChange, RegistryRow, SessionCandidate, SessionWinner,
    },
    session::{
        call_cancel_header, call_frame_header, call_header, catalog_header,
        effect_status_result_header, effect_status_running_header, send_bye_bounded,
        send_hello_refusal_bye, ByeSendError, CatalogCredit, CatalogCreditPool,
        CatalogCreditReacquirer, CloseReason, EchoError, HelloParams, NegotiatedSession,
        OutboundFrame, SessionClosed, SessionDriver, SessionEvent, SessionHandle, SessionSendError,
        FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2, FEATURE_MGMT_V1, RECIPIENT_TOMBSTONED_BYE,
        SENDER_MEMBERSHIP_FENCED_BYE, SUPPORTED_FEATURES,
    },
    time::LastHeard,
    transport::{respond, NoiseSession, HANDSHAKE_TIMEOUT},
};
use futures_util::{future::join_all, StreamExt};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use subc_client_rs::{ModuleHandle, ModuleStopHandle, ServeOptions};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch, Mutex, Notify, Semaphore},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

use crate::blocking::run_blocking;
use crate::listener_rate::{admit_inbound, SourceLimits, SourceSlot};
pub(crate) use crate::store::ExposureProvenance;
use crate::store::{HubHelloAttempt, RosterCasCommit, RosterRetryCommit};

#[cfg(test)]
use crate::{
    admission::{OrgBindingRefusal, OrgTransportAdmission},
    forwarder::TestInlineOutputWait,
};

use crate::{
    admission::{OrgAuthoritySnapshot, OrgTransportGate},
    forwarder::{
        CallSurfaceKind, EffectAdmission, EffectRegistry, ExecutionBudget, Forwarder, InboundCall,
        OutboundCallFrame, RingAdmission,
    },
    ledger::{LedgerAdmission, LedgerQuotaObserver, LedgerReachability, LedgerRetention},
    rdv_relay::{RelayControlHandle, RelayDialError, RelayGrantTicket, RelayNoiseRole},
    reachability::{
        CountedStream, OutsideSession, PrefixedStream, ProbeWatch, PROBE_PREFACE_BYTES,
    },
    reexport::{
        preflight_manifests, reexportable_for_peer, validate_class_a, CatalogCapViolation,
        CLASS_B_MANIFEST_BYTES_PER_PEER, CLASS_B_TOTAL_MODULES,
    },
    roster::{
        org_session_admission_fresh, DeviceClass, DomainGenerationSet, LocalMembershipAuthority,
        LocalTrust, OrgMembership, Provenance, RosterAuthority, RosterEntry,
    },
    store::{
        AuditPruneContinuation, AuthorityBootSnapshot, AuthorityRegressionLatch, AuthoritySeverity,
        CappedLedgerAnswer, CappedLedgerBody, DurableExposureRecord, FedStore,
        RdvReenrollmentResetRequirement, RdvSupersessionDisposition, RdvSupersessionReconciliation,
        RelayAttemptOutcome, SessionFactsOutcome, SettlementTransition,
    },
    subc::{CatalogClient, CatalogClientError, ConsumerDispatchShared, LocalCatalog, PeerDispatch},
};

#[cfg(test)]
use cortexkit_fed_client::StatusQueryAnswer;
use cortexkit_fed_client::{
    pending_status_queries, reconcile_live_effect, reconcile_peer, LedgeredTerminalDisposition,
    LiveReconcile, PendingStatusQueries, ReconcileResult, RecoveryAccounting, RecoveryPermit,
    RecoverySettlement, RecoveryWaiters, EFFECT_STATUS_CONCURRENT_LIMIT,
    EFFECT_STATUS_RATE_PER_SECOND,
};

type RecoveryContext = cortexkit_fed_client::RecoveryContext<PeerAdmission, RecoveryOwner>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteEndpoint {
    Inbound(SocketAddr),
    Outbound(SocketAddr),
    Relay,
    Unknown,
}

trait SessionStream: AsyncRead + AsyncWrite + Unpin + Send {}

type BoxedSessionStream = Box<dyn SessionStream>;
type AcceptedConnection = RawConnection;

#[cfg(any(test, feature = "fault-hooks"))]
use crate::store::FaultPoint;
#[cfg(test)]
use crate::store::LedgerAnswer;

/// Dial backoff (fed-wire §2.1): 1 s initial, 60 s cap, ±20 % jitter.
const DIAL_BACKOFF_INITIAL: Duration = crate::backoff::PEER_DIAL.initial;
const DIAL_BACKOFF_CAP: Duration = crate::backoff::PEER_DIAL.cap;
/// How much longer than the peer this computer waits for the answer to a call.
/// The peer counts the call's limit from when the call arrives and then says
/// that it has passed, so its word needs time for the way there and back.
const ANSWER_GRACE: Duration = Duration::from_secs(5);
/// A provider generation gets five seconds to finish requests accepted before it
/// is frozen, because its module is gone or because a replacement has waited for
/// them long enough. Expiry requests cooperative force-cancel;
/// activation still waits for observable quiescence rather than treating the
/// cancellation request as an acknowledgement.
const PROVIDER_DRAIN_DEADLINE: Duration = Duration::from_secs(5);
const PROVIDER_SESSION_LOSS_STOP_BUDGET: Duration = Duration::from_secs(2);
const PROVIDER_FORCE_CANCEL_SETTLE_BUDGET: Duration = Duration::from_secs(1);
/// A failed registration of a peer's modules is tried again after 250 ms, and
/// the pause doubles up to a minute. The peer sends its list again only when it
/// changes, so nobody else would try.
const PROVIDER_RECONCILE_RETRY_INITIAL: Duration = Duration::from_millis(250);
const PROVIDER_RECONCILE_RETRY_CAP: Duration = Duration::from_secs(60);
/// The first three retries cover ordinary loopback daemon readiness races. A
/// failure after them is an error in the log, once for each list.
const PROVIDER_RECONCILE_QUIET_RETRIES: usize = 3;
const TOMBSTONE_RETRY_INITIAL: Duration = Duration::from_secs(1);
const TOMBSTONE_RETRY_CAP: Duration = Duration::from_secs(60);
const EXPOSURE_RECOVERY_RETRY_INITIAL: Duration = crate::backoff::EXPOSURE_RECOVERY.initial;
const EXPOSURE_RECOVERY_RETRY_CAP: Duration = crate::backoff::EXPOSURE_RECOVERY.cap;
const INCOMPATIBLE_DAEMON_BYE: &str = "incompatible_daemon";
/// The goodbye to an introduced computer whose machine id isn't proven yet and
/// whose hello doesn't settle it. The pairing stays, and the computer tries
/// again after a pause.
const MACHINE_UNPROVEN_BYE: &str = "fed_machine_unproven";
/// The side that says it couldn't settle its open changes on the new session, so
/// the session never opened there.
const RECOVERY_INCOMPLETE_BYE: &str = "fed_recovery_incomplete";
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

const EFFECT_STATUS_RATE_BURST: f64 = 32.0;
const STARTUP_BUFFER_OVERFLOW_BYE: &str = "fed_startup_buffer_overflow";
const FORWARDER_OUTPUT_CHANNEL_CAPACITY: usize = 64;

// Startup recovery must keep reading the ordered transport so effect-status
// results cannot be trapped behind ordinary frames. These explicit memory-policy
// limits allow a legitimate short recovery burst while preventing one peer from
// retaining an OOM-sized queue before admission can apply its execution limit.
const STARTUP_BUFFER_EVENT_LIMIT: usize = 1_024;
const STARTUP_BUFFER_SESSION_BYTE_LIMIT: u64 = 256 * 1024 * 1024;
const STARTUP_BUFFER_PROCESS_BYTE_LIMIT: u64 = 1024 * 1024 * 1024;

/// Process-wide ceiling on catalog snapshots being DOM-parsed at once, across
/// ALL peers. Parsing is DOM-first, so this separately bounds transient parse
/// allocations after the session driver's assembled/queued byte credit.
const CATALOG_PARSE_CONCURRENCY: usize = 8;
/// Assembled, queued, and parsing catalog bodies retain at most 8 MiB across
/// every peer of one daemon. Byte weighting allows smaller snapshots to share
/// that budget while always admitting one maximum-legal snapshot.
const CATALOG_RETAINED_BODY_BYTE_LIMIT: usize =
    CATALOG_PARSE_CONCURRENCY * MAX_CATALOG_BODY_BYTES as usize;

const CATALOG_SEED_ATTEMPTS: usize = 3;
const CATALOG_SEED_RETRY_DELAY: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompatibleTerminal {
    pub message: String,
}

pub type CatalogWatchValue = Option<Result<Arc<LocalCatalog>, IncompatibleTerminal>>;

/// Where the authority boot projection stands.
///
/// `AuthorityLocked` and `Failed` are set from a boot snapshot and from a
/// failed boot read. The org plane is deliberately unwired, so the read finds
/// no rows and neither fires yet. Production still runs the boot read.
// org plane deliberately unwired; boot read kept per owner ruling
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthorityBootStatus {
    Loading,
    Ready,
    AuthorityLocked,
    Failed(String),
}

/// How one authority axis stands.
///
/// Only the test accessors report it: the admission path asks `usable`
/// instead, so a production build constructs none of these variants.
// org plane deliberately unwired; boot read kept per owner ruling
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthorityAxisStatus {
    Missing,
    Stale,
    Fenced,
    Usable,
}

#[derive(Debug, Clone, Copy)]
struct RuntimeAuthorityAxis {
    generation: u64,
    admits: bool,
    fresh: bool,
}

#[derive(Debug)]
struct AuthorityDomainState {
    boot_status: AuthorityBootStatus,
    accounts: HashMap<(String, String), RuntimeAuthorityAxis>,
    devices: HashMap<(String, String), RuntimeAuthorityAxis>,
    local_orgs: HashMap<String, RuntimeAuthorityAxis>,
    /// Read only from the boot snapshot, which stays empty while the org plane
    /// is unwired in production.
    // org plane deliberately unwired; boot read kept per owner ruling
    #[cfg_attr(not(test), allow(dead_code))]
    org_floors: HashMap<String, u64>,
    regressions: HashMap<String, AuthorityRegressionLatch>,
    // Read only from the boot snapshot while the org plane is unwired.
    // org plane deliberately unwired; boot read kept per owner ruling
    #[cfg_attr(not(test), allow(dead_code))]
    legacy_unattributed_fence: Option<u64>,
}

/// In-memory projection of durable org authority for the process.
///
/// Local org authority, account standing and device bindings are tracked separately.
/// Org-domain admission stays closed until the boot snapshot is ready.
#[derive(Debug, Default)]
pub struct AuthorityDomains {
    state: StdRwLock<AuthorityDomainState>,
}

/// Everything shared by all peers of one fed-module process.
pub struct Shared {
    pub settings: Option<watch::Receiver<Option<crate::settings::Settings>>>,
    pub keypair: Arc<DeviceKeypair>,
    pub remote_pairing: std::sync::OnceLock<Arc<crate::remote_pair_runtime::RemotePairHub>>,
    pub secrets: std::sync::OnceLock<Arc<crate::secret_source::SecretSource>>,
    pub local_pairing: std::sync::OnceLock<Arc<crate::computer_pairing::LocalPairing>>,
    pub profile: Profile,
    pub store: Arc<FedStore>,
    /// Live roster projection shared by every peer runtime and control path.
    pub roster: Arc<RosterAuthority>,
    /// Account removals enforced by the router before the store records them.
    pub transient_tombstones: Arc<TransientTombstones>,
    /// Shared local account/org membership authority consumed by every peer.
    pub local_membership: Arc<LocalMembershipAuthority>,
    /// Durable org-domain authority. Its admission gate stays closed while
    /// this holds the default (not-ready) state.
    pub authority_domains: Arc<AuthorityDomains>,
    pub catalog: CatalogClient,
    /// Retained catalog sender. It lives here so dropping the poller cannot make
    /// receiver closure look like an incompatible daemon.
    pub catalog_tx: watch::Sender<CatalogWatchValue>,
    /// Established sessions only, keyed by the pinned peer fingerprint.
    /// Each value is a pair: the first integer is the owning manager's `Peer`
    /// address (`std::ptr::from_ref(peer) as usize`), used only for identity
    /// comparison; the second is its keepalive interval in milliseconds. The
    /// manager's `Arc<Peer>` keeps that address stable through teardown, so a late
    /// teardown from an old manager cannot remove a new manager's entry.
    pub active_peers: StdMutex<HashMap<String, (usize, u64)>>,
    pub sharing: SharingRegistry,
    /// Wakes the hub whenever the active-set cadence may have changed.
    pub catalog_hub_wake: Notify,
    pub dispatch: Arc<ConsumerDispatchShared>,
    pub relay_control: Option<RelayControlHandle>,
    pub connection_file: PathBuf,
    /// The fed-module's own module id + launch nonce (consumer identity for
    /// re-export provider connections' HELLOs under the P2 reservation).
    pub own_module_id: String,
    pub health: Arc<HealthState>,
    pub probe_watch: ProbeWatch,
    pub shutdown: CancellationToken,
    pub effect_rollback: Arc<Notify>,
    /// Process-wide assembled/queued/parsing catalog body budget.
    pub catalog_credit_pool: CatalogCreditPool,
    /// Process-wide catalog-parse concurrency limiter (bounds peak parse memory
    /// across all peers; see CATALOG_PARSE_CONCURRENCY).
    pub catalog_parse_permits: Arc<Semaphore>,
    /// Aggregate retained frame-body budget for every session waiting on startup
    /// recovery. Per-session limits alone do not bound simultaneous reconnects.
    pub startup_buffer_budget: Arc<StartupBufferBudget>,
    /// Leaf bridges (fed-wire §3.9) to and from every peer.
    pub leaf_bridges: Arc<LeafBridges>,
}

impl Shared {
    pub(crate) fn live_settings(&self) -> Option<crate::settings::LiveSettings> {
        self.settings
            .as_ref()?
            .borrow()
            .as_ref()
            .map(|settings| settings.live)
    }

    fn link_limits(&self) -> Option<crate::settings::LinkLimits> {
        self.settings
            .as_ref()?
            .borrow()
            .as_ref()
            .map(|settings| settings.links)
    }
}

#[path = "runtime/share_serving.rs"]
mod share_serving;

struct BeforeIncompatibleCancel {
    published: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuditRetentionWakeOutcome {
    idle_oldest: Option<Option<u64>>,
    continuation_target: Option<AuditPruneContinuation>,
    self_reschedule: bool,
    chain_broken_at: Option<i64>,
    /// The row cap deleted rows still inside the age window during this wake.
    /// The worker loop decides how often to say so (see `CapPruneLog`).
    cap_pruned_within_window: bool,
}

/// Rate-limits the warning that the audit row cap is deleting rows younger
/// than the configured age window. On a machine serving phones the cap prunes
/// inside the window on nearly every wake, so a warning per wake would fill the
/// log with one repeated line. Health already reports the effective retention;
/// the log says when the condition starts, at most once an hour while it
/// lasts, and once when it stops.
#[derive(Debug, Default)]
struct CapPruneLog {
    active: bool,
    last_warned_ms: Option<u64>,
}

const CAP_PRUNE_WARN_INTERVAL_MS: u64 = 60 * 60 * 1000;

#[derive(Debug, PartialEq, Eq)]
enum CapPruneLogLine {
    Warn,
    Stopped,
}

/// Per-peer tunnel state for the health.check domain report (charter:
/// health from day one — per-peer tunnel state, keepalive freshness proxy).
pub struct HealthState {
    peers: std::sync::Mutex<HashMap<PublicKey, PeerHealthEntry>>,
    audit_chain_broken: std::sync::Mutex<Option<i64>>,
    /// The evidence file the rows removed past the newest break were copied
    /// to, when they were; reported beside the break until it is
    /// acknowledged.
    audit_break_evidence: std::sync::Mutex<Option<String>>,
    /// How many preserved breaks are not yet acknowledged.
    audit_unacknowledged_breaks: std::sync::atomic::AtomicU64,
    audit_oldest_retained_ms: std::sync::Mutex<Option<u64>>,
    /// The store whose audit commits health watches, once the daemon has
    /// attached it. Weak, so health never keeps a closed store alive.
    audit_store: std::sync::OnceLock<std::sync::Weak<FedStore>>,
    stored_policy: StdMutex<device_configuration::StoredPolicyHealth>,
    #[cfg(test)]
    before_policy_snapshot: StdMutex<Option<OneShotTestHook>>,
    rendezvous: std::sync::Mutex<RendezvousHealth>,
    account_unreachable_since: StdMutex<Option<health::AccountOutage>>,
    renewal_health: std::sync::OnceLock<std::sync::Weak<crate::rdv_renew::Renewal>>,
    rendezvous_credential_error: AtomicBool,
    /// The credential and the store's account don't make a sign-in together.
    sign_in_again: AtomicBool,
    /// Beside `rendezvous` and not one of its values, because this computer
    /// goes on connecting: the two alternate, and each connection works.
    shared_identity: shared_identity::SharedIdentity,
    /// Whether the saved request to join an account can't be read, which keeps this computer
    /// off its account until the person cancels it.
    saved_request_unreadable: AtomicBool,
    identity_error: std::sync::Mutex<Option<IdentityBoot>>,
    candidate_publication: std::sync::Mutex<CandidatePublicationHealth>,
    /// Why the listen address could not be opened at startup, when it could
    /// not. Never cleared: the address changes only on a restart.
    listen_failure: std::sync::Mutex<Option<ListenFailure>>,
    /// The configured port and the spare one in use, if the first was taken at
    /// startup.
    spare_port: std::sync::Mutex<Option<(u16, u16)>>,
    /// Since when changes of shared permissions can't be read, once people should know.
    records_unread_since: std::sync::Mutex<Option<u64>>,
    removal_unread: AtomicBool,
    bus_publish: std::sync::Mutex<BusPublishHealth>,
    /// The mapping state and the last reachability verdict, written together
    /// from the same mapping-controller step.
    wan_port_mapping: std::sync::Mutex<(
        crate::wan_mapping::MappingState,
        Option<crate::wan_mapping::WanReachabilityReport>,
    )>,
    /// Whether macOS refuses this process the local network. Only the device
    /// list shows it. Phones still connect and the relay still works, so it
    /// never degrades health and the health report leaves it out.
    local_network_refused: AtomicBool,
    /// The name of the macOS app that this process runs in, read when the
    /// refusal is first shown.
    app_name: std::sync::OnceLock<Option<String>>,
    catalog_modules: std::sync::Mutex<HashMap<String, usize>>,
    last_successful_poll_ms: AtomicU64,
    unverified_offers_dropped: AtomicU64,
    /// The WAN listener's source limits, installed when the listener starts,
    /// so health can report lifetime refused-handshake totals. `None` on
    /// dial-only processes or before the listener starts, where the totals
    /// read as zero; health never degrades on these numbers.
    inbound_source_limits: std::sync::Mutex<Option<Arc<SourceLimits>>>,
    /// Where this machine's own key record comes from. It lives here, beside
    /// the alerts it feeds, because every peer runtime already shares this
    /// value and no other shared value can be extended without touching every
    /// place that builds one.
    own_key_record: std::sync::RwLock<Arc<dyn OwnKeyRecordSource>>,
    identity_alerts: std::sync::Mutex<IdentityAlerts>,
    /// The drain latch and ledgered in-flight gauge. They live here because
    /// both of their users already hold this value: the module handler that
    /// hears the daemon's drain notice, and every peer runtime, whose
    /// forwarders check the latch and count toward the gauge.
    serving_drain: Arc<crate::forwarder::ServingDrain>,
    /// Per-peer subscription limits. They live here for the same reason as
    /// the drain state: every peer runtime already shares this value, and the
    /// limits must outlast each session so a reconnect does not reset them.
    serving_subscriptions: Arc<crate::subscription::SubscriptionLimits>,
    /// Per peer, the proof of its current session (fed-wire §3.6.1). Weak, so
    /// a dropped session reads as not verified.
    release_builds: std::sync::Mutex<HashMap<PublicKey, std::sync::Weak<ReleaseProof>>>,
    /// The sessions to rotate when this machine's own key record changes.
    /// It lives here for the same reason as `own_key_record`.
    own_record_sessions: Arc<OwnRecordSessions>,
    hub_sessions: hub_sessions::HubSessions,
    hub_move_notification_failures: StdMutex<hub_move::NotificationFailures>,
    hub_leave_retries: hub_leave::FinalizeRetries,
    hub_bus_readiness: hub::BusReadiness,
    /// Bumped whenever a paired computer's re-exported providers or its away
    /// state change, which wakes `callosum.remote_providers_watch`. It lives
    /// here because every peer's admission already holds this value.
    remote_providers: tokio::sync::watch::Sender<u64>,
    #[cfg(test)]
    sender_catalog_suppression_log_events: AtomicU64,
}

/// The source of this machine's own key record (N1 design §3.2).
///
/// Claustrum owns the keys and their versions; production reads them through
/// [`VaultOwnKeyRecord`]. A kind the source cannot serve is not announced,
/// and a machine with no kind announces no record: a record is never invented
/// here.
pub trait OwnKeyRecordSource: Send + Sync {
    /// The keys this machine can announce now, each at its vault version.
    fn current(&self) -> Option<KeyRecord>;
}

/// A source with nothing to announce: the default until the vault reader is
/// installed, and what a process with no vault reader keeps.
pub struct NoOwnKeyRecord;

/// Public key kinds announced from this machine's vault.
pub const MSGSIG_KIND: &str = "msgsig_ed25519";
pub const VAULT_TRANSFER_KIND: &str = "vault_transfer_x25519";
pub const FLEET_EPOCH_WRAP_KIND: &str = "fleet_epoch_wrap_x25519";
pub use fed_base::fleet_carrier::FLEET_RECORD_KIND;
pub const BUS_SEAL_KIND: &str = "bus_seal_x25519";

/// How often this machine re-reads its own keys when a watch is unavailable.
///
/// A rotation reaches a peer only in its next session, because the record
/// rides the hello, so a refresh faster than sessions are established buys
/// nothing; slower would leave new sessions announcing a rotated-out key for
/// longer than an operator waiting on a rotation expects. One minute bounds
/// that window, and each kind costs three small local calls that read
/// metadata and a public key, never a secret.
pub const OWN_KEY_RECORD_REFRESH: Duration = Duration::from_secs(60);

/// This machine's own record as last read from the vault (N1 design §3.2).
///
/// Each kind holds the result of its last read only. A failed read omits that
/// kind, so a failure is never answered with a value read earlier: announcing nothing
/// leaves what peers hold untouched, while a stale key announced after a
/// rotation would be one peers keep sealing to.
#[derive(Default)]
pub struct VaultOwnKeyRecord {
    current: std::sync::RwLock<Option<KeyRecord>>,
    /// The reason of the last failed read, so a failure that repeats on every
    /// refresh is logged once, and its end is logged too.
    last_failure: std::sync::Mutex<Option<String>>,
    /// The same for the `vault_transfer_x25519` read. A transfer key that does
    /// not exist yet is not a failure and is never recorded here.
    last_transfer_failure: std::sync::Mutex<Option<String>>,
    last_epoch_wrap_failure: std::sync::Mutex<Option<String>>,
    last_fleet_record_failure: std::sync::Mutex<Option<String>>,
    last_bus_seal_failure: std::sync::Mutex<Option<String>>,
    /// The sessions told when the record changes, so a peer learns of the
    /// change without waiting for its next ordinary reconnect.
    sessions: Arc<OwnRecordSessions>,
    /// Each kind's key as of the last rotation it caused (or the first read
    /// announcing it). A kind stays here after it drops out of the record.
    rotated_for:
        std::sync::Mutex<std::collections::BTreeMap<String, fed_core::frame::VersionedKey>>,
}

/// The live ordinary sessions that announced this machine's own key record
/// in their `hello`, by peer.
///
/// The record rides only the hello, so a session established before a
/// change keeps showing its peer the old record. When the record gains a
/// kind or a kind's key changes, each such session with a `computer` peer is
/// rotated (fed-wire §3.5: drain, bye, redial), and the successor's hello
/// carries the new record. Phones and share sessions do not use these keys,
/// so they are left alone.
#[derive(Default)]
pub(crate) struct OwnRecordSessions {
    state: StdMutex<OwnRecordSessionsState>,
    key_changes: watch::Sender<u64>,
}

#[derive(Default)]
struct OwnRecordSessionsState {
    /// Bumped on every change that rotates sessions. A session prepared
    /// under an older value announced a record that may already be stale.
    generation: u64,
    recovery_generation: u64,
    /// Currently available recovered kinds, with their recovery stamp and version.
    recovered: BTreeMap<String, (u64, u64)>,
    sessions: HashMap<PublicKey, OwnRecordSession>,
}

#[derive(Default)]
struct OwnRecordHello {
    generation: u64,
    recovery_generation: u64,
    announced: Option<KeyRecord>,
    seen: Option<KeyRecordSeen>,
    omitted_hub: Option<HubHelloAttempt>,
    pairing_permission: Option<fed_core::frame::LetsYouAdd>,
    pairing_generation: Option<u64>,
}

struct OwnRecordSession {
    rotate: fed_core::session::RekeyTrigger,
    /// Read at rotation time, so the peer's current device class decides.
    admission: std::sync::Weak<PeerAdmission>,
    health: std::sync::Weak<HealthState>,
    hello: OwnRecordHello,
}

struct OwnKeyWatchFallback {
    category: &'static str,
    retry_after: Duration,
}

#[cfg(test)]
mod own_key_watch_tests {
    include!("runtime/own_key_watch_tests_01_tests.rs");
}

/// Operator-facing identity alerts, each keyed by the peer's fingerprint.
#[derive(Default)]
struct IdentityAlerts {
    /// Per peer, the kinds it echoed at a version above the one this machine
    /// serves: (peer name, kind -> the version that peer echoed). Each kind
    /// is withheld from that peer alone, from its next session.
    key_record_echoes: BTreeMap<String, (String, BTreeMap<String, u64>)>,
    /// Peers announcing a machine id other than the one bound at pairing:
    /// (peer name, bound id, announced id).
    machine_id_conflicts: BTreeMap<String, (String, String, String)>,
    /// Per (peer fingerprint, kind), an announced key that contradicted the
    /// stored one: (peer name, what happened).
    key_record_warnings: BTreeMap<(String, String), (String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RendezvousHealth {
    Connected,
    Unreachable,
    Disabled,
    Refused,
    #[serde(rename = "not_enrolled")]
    NotEnrolled,
    #[serde(rename = "account_deleted")]
    AccountDeleted,
    /// This computer was removed from its account and signed out.
    #[serde(rename = "device_removed")]
    DeviceRemoved,
    #[serde(rename = "waiting_for_approval")]
    WaitingForApproval,
    #[serde(rename = "account_key_mismatch")]
    AccountKeyMismatch,
    /// The network's proxy is why the account service can't be reached. Only
    /// the health summary says so; readers of this value see `unreachable`.
    #[serde(untagged, serialize_with = "serialize_unreachable")]
    ProxyFault(cortexkit_fed_client::internet::Fault),
}

fn serialize_unreachable<S: serde::Serializer>(
    _: &cortexkit_fed_client::internet::Fault,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde::Serialize::serialize(&RendezvousHealth::Unreachable, serializer)
}

impl RendezvousHealth {
    /// Whether this computer is signed in, so that it can get relay pipes now or
    /// as soon as the account service answers again.
    fn signed_in(self) -> bool {
        match self {
            Self::Connected | Self::Unreachable | Self::Refused | Self::ProxyFault(_) => true,
            Self::Disabled
            | Self::NotEnrolled
            | Self::AccountDeleted
            | Self::DeviceRemoved
            | Self::WaitingForApproval
            | Self::AccountKeyMismatch => false,
        }
    }

    /// Whether a sign-in is what this computer needs. Waiting for an approval,
    /// for example, isn't.
    fn signed_out(self) -> bool {
        matches!(
            self,
            Self::NotEnrolled | Self::AccountDeleted | Self::DeviceRemoved
        )
    }

    /// The one-line reason while this computer is signed out of an account it
    /// had joined. That is a normal state, not a failure.
    fn signed_out_summary(self) -> Option<&'static str> {
        match self {
            Self::AccountDeleted => {
                Some("Signed out: this computer's CortexKit account was deleted.")
            }
            Self::DeviceRemoved => Some(
                "This computer was removed from your account. To add it again, run ck account login --pair.",
            ),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
enum BusPublishHealth {
    #[default]
    NoFailure,
    NotSetUp,
    FailingSince(tokio::time::Instant),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidatePublicationHealth {
    Healthy,
    NoCandidates,
    CannotEnumerate,
}

#[derive(Clone, serde::Serialize)]
pub struct LedgerCapacityHealth {
    pub quota_rows: u64,
    pub quota_bytes: u64,
    pub reservation_bytes: u64,
    pub capacity_ratio: f64,
    pub guaranteed_concurrent_admissions: u64,
    pub local_execution_target: u64,
    pub reservation_full_observed: bool,
    /// The peer's last change was refused, and the next ones will be, too: its
    /// ledger is at one of the two quotas with changes that the peer hasn't
    /// confirmed, so none can be deleted. Unlike the other fields, this
    /// degrades health. A new session starts without it.
    pub refuses_changes: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelState {
    Dialing,
    AwaitingDial,
    Established,
    Dormant,
    Away,
    Unpaired,
    FedSuspended,
    Closed(String),
    Other(String),
}

#[derive(Clone, serde::Serialize)]
pub struct PeerHealthEntry {
    #[serde(skip)]
    computer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport_fault: Option<String>,
    #[serde(skip)]
    unpaired_there: bool,
    pub away_since_ms: Option<u64>,
    /// The peer's display name; identity is carried by the public-key map key.
    pub name: String,
    #[serde(skip)]
    registry_renamed: bool,
    /// `dialing` | `awaiting_dial` | `established` | `dormant` | `closed:<reason>`
    pub tunnel: TunnelState,
    /// `direct` for TCP sessions, `relay` for relay WebSocket sessions. Omitted while no session is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carrier: Option<&'static str>,
    /// Whether the active session carried the second key exchange (fed-wire
    /// §3.11). Omitted while no session is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantum_safe: Option<bool>,
    /// Unix ms of the last state transition.
    pub since_unix_ms: u64,
    /// Shared across tunnel transitions; the session driver writes without
    /// taking the health snapshot's peer-map lock. Zero serializes as null.
    #[serde(serialize_with = "serialize_last_seen")]
    last_seen_unix_ms: Arc<AtomicU64>,
    #[serde(skip)]
    pairing_counter: Option<u64>,
    #[serde(skip)]
    lets_us_add: Option<fed_core::frame::LetsYouAdd>,
    #[serde(skip)]
    our_app: Option<Arc<crate::remote_pair_runtime::OwnAppReport>>,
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
    /// The peer's ledger quotas. Warnings are informational and never close the
    /// serving gate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger_capacity: Option<LedgerCapacityHealth>,
    /// Subscriptions currently open for this peer, across all of its
    /// sessions: counted from `open` until the subscription ends.
    pub subscriptions_live: u64,
    /// Subscriptions of this peer that ended `lagged` since the process
    /// started.
    pub subscription_ends_lagged: u64,
    /// Subscriptions of this peer that ended `module_restarted` since the
    /// process started.
    pub subscription_ends_module_restarted: u64,
    #[serde(skip)]
    catalog_sender_suppressed: bool,
    #[serde(skip)]
    authority_gate: Option<MutationGateState>,
}

struct HealthLedgerQuotaObserver {
    health: Arc<HealthState>,
    peer_key: PublicKey,
    peer_name: String,
}

struct CatalogReservation {
    health: Arc<HealthState>,
    peer_fp: String,
    previous: Option<usize>,
    committed: bool,
}

/// A peer's name and sealing keys, as the one accessor serves them to local
/// consumers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerKeys {
    pub public_key: PublicKey,
    /// Pairing identity read in the same store snapshot as the key record.
    pub device_class: Option<DeviceClass>,
    pub pairing_id: String,
    /// The machine id bound at pairing, unless the peer has contradicted it.
    pub machine_id: Option<String>,
    pub key_record: Option<KeyRecord>,
    /// Peer device platform from the rendezvous registry: a cloud-reported hint,
    /// never an attested fact or trust input.
    pub registry_platform: Option<String>,
}

/// A rostered phone named by the operator, independent of its push route state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTarget {
    pub public_key: PublicKey,
    pub name: String,
}

pub struct PushTargetRoster {
    pub targets: Vec<PushTarget>,
    pub complete: bool,
}

#[cfg(test)]
mod push_targets_tests {
    include!("runtime/push_targets_tests_01_tests.rs");
}

/// At most one warning in this interval about failed registry-platform reads.
/// The hint is optional, so a failing read must not flood the log on every
/// accessor call, but a failure that persists must keep showing up rather
/// than being reported once per process.
const REGISTRY_PLATFORM_WARN_INTERVAL: Duration = Duration::from_secs(60);

static REGISTRY_PLATFORM_WARNING: StdMutex<WarningRateLimit> = StdMutex::new(WarningRateLimit {
    last_logged_at: None,
    suppressed: 0,
});

/// Rate limit for one recurring warning: the first occurrence is logged, then
/// at most one per [`REGISTRY_PLATFORM_WARN_INTERVAL`], each carrying the
/// number of occurrences it stood in for.
struct WarningRateLimit {
    last_logged_at: Option<std::time::Instant>,
    suppressed: usize,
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
    accepted_rx: mpsc::Receiver<AcceptedConnection>,
    /// Account-scoped rendezvous control messages wake the peer loop without
    /// going through the data-plane SessionDriver or its staleness timers.
    control_rx: mpsc::Receiver<PeerControl>,
}

#[derive(Clone)]
pub struct PeerControlHandle {
    tx: mpsc::Sender<PeerControl>,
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
    /// The same endpoints were refreshed. Only a parked peer with a newly
    /// usable candidate needs to wake; this is not a reason to interrupt a dial
    /// or shorten an existing backoff.
    RegistryLifetimesRefreshed,
    /// The account service says that the peer has come online, at the addresses
    /// it had before. Ends a pause between two failed dials and resets the
    /// backoff. A running dial goes on; if it fails, no pause follows it.
    CameOnline,
    /// A new pairing ends the retry pause for an earlier removal.
    PairingGranted,
    /// This computer woke up. Closes a session whose peer was silent for too
    /// long, and otherwise acts like [`Self::CameOnline`].
    Woke,
    /// An authoritative registry snapshot withdrew rendezvous state for this
    /// peer. Static profile configuration remains, but live sessions must close.
    SnapshotWithdrawn,
    /// Close sessions and providers that retain the old peer's bind identity;
    /// acknowledge only after they can no longer admit calls for a replacement.
    ProfileWithdrawn(oneshot::Sender<()>),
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
    peer_lifecycle: Arc<Mutex<()>>,
    peer_tasks: Arc<StdMutex<Option<tokio::task::JoinSet<()>>>>,
    /// Wakes the policy watcher when a runtime that a reload didn't wait for any
    /// longer has ended, so that its replacement starts at once.
    withdrawn_peer_ended: Arc<Notify>,
    /// Asks the policy watcher for a pass over the stored policy although it
    /// hasn't changed, because a device of it has no runtime.
    missing_peer: Arc<Notify>,
    panicked_peers: Arc<peer_restart::PanickedPeers>,
    executor: Option<tokio::runtime::Handle>,
    registry_rows: Arc<StdMutex<HashMap<PublicKey, RegistryRow>>>,
    paired_names: Arc<StdRwLock<HashMap<PublicKey, String>>>,
    /// The device policy of the last pass over the store, at first the one of the
    /// start.
    device_policy: Arc<StdRwLock<Arc<Profile>>>,
    /// The one inventory reader shared by every open `callosum.devices_watch`.
    devices_feed: Arc<crate::devices_watch::InventoryFeed>,
    pub(crate) peer_keys_feed: Arc<crate::peer_keys::PeerKeyFeed>,
    device_access_feeds: Arc<device_access::DeviceAccessFeeds>,
    roster_failure_log: Arc<StdMutex<fed_core::time::FailureLogThrottle>>,
    grace_failure_log: Arc<StdMutex<fed_core::time::FailureLogThrottle>>,
    #[cfg(test)]
    before_peer_insert: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    after_roster_commit: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    before_candidate_refresh: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    after_roster_downgrade: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    before_grace_cas: Arc<StdMutex<Option<TestStageWait>>>,
    #[cfg(test)]
    live_candidate_applications: Arc<AtomicU64>,
    /// Reads of the inventories that local watches follow, so a test can see
    /// how often a watch reads.
    #[cfg(test)]
    inventory_reads: Arc<AtomicU64>,
    #[cfg(test)]
    before_peer_retire: Arc<StdMutex<Option<TestStageWait>>>,
    #[cfg(test)]
    before_peer_run: Arc<StdMutex<Option<OneShotTestHook>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerOrigin {
    StaticProfile,
    RendezvousDiscovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerMembershipStatus {
    Allowed,
    /// The leave retirement removed the row, but its terminal can still drain.
    Leaving,
    Unpaired,
    /// The account doesn't list the device any more.
    Removed,
    Refused,
    /// Nothing in memory refuses the device, and its stored row couldn't be read.
    Unreadable,
}

/// How long a live profile reload waits for a retiring peer's sessions to
/// close before it gives up; the next reload retries.
const PROFILE_WITHDRAW_ACK_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a profile reload waits for a retiring peer that an earlier reload has
/// already told to end.
const PROFILE_WITHDRAW_AGAIN_TIMEOUT: Duration = Duration::from_secs(1);

struct RendezvousPeerEntry {
    admission: Arc<PeerAdmission>,
    control: PeerControlHandle,
    origin: PeerOrigin,
    withdrawing: bool,
    /// Answered when the task has carried out the command to end that a policy
    /// reload gave it. Kept here between two reloads, so that a task is told once.
    withdrawal_answer: Option<oneshot::Receiver<()>>,
    retired: CancellationToken,
    /// Advisory live addresses also served to local hub consumers. Dialing
    /// remains owned by the peer's connection manager.
    hub_live_candidates: Vec<LiveOffer>,
    /// The last row used for this runtime's dial notification. A bulk snapshot
    /// replaces the authoritative rows before notifying any peer.
    last_notified_candidates: Option<Vec<Candidate>>,
    /// Whether that same row said that the peer is online. `None` until this
    /// runtime has been notified of a row.
    last_notified_online: Option<bool>,
    /// The registry facts last sent to scope reconciliation. Snapshots can
    /// replace the cached row before its notification compares them.
    last_scope_registry_facts: Option<rendezvous::RegistryScopeFacts>,
}

/// Route an accepted connection to its peer runtime by authenticated key.
#[derive(Clone)]
pub struct AcceptRouter {
    inner: Arc<AcceptRouterInner>,
}

#[derive(Default)]
pub struct TransientTombstones(StdMutex<HashMap<PublicKey, TransientTombstoneState>>);

impl TransientTombstones {
    fn allows(&self, key: PublicKey) -> bool {
        crate::lock_poison::lock_or_refuse(&self.0).is_ok_and(|tombstones| {
            !tombstones
                .get(&key)
                .is_some_and(TransientTombstoneState::is_active)
        })
    }

    fn allows_without_waiting(&self, key: PublicKey) -> bool {
        // Retirement already holds the journal and store transaction. Refuse
        // on contention or poison instead of waiting for a removal publisher.
        self.0.try_lock().is_ok_and(|tombstones| {
            !tombstones
                .get(&key)
                .is_some_and(TransientTombstoneState::is_active)
        })
    }

    fn active_keys(&self) -> Option<HashSet<PublicKey>> {
        let tombstones = crate::lock_poison::lock_or_refuse(&self.0).ok()?;
        Some(
            tombstones
                .iter()
                .filter_map(|(key, state)| state.is_active().then_some(*key))
                .collect(),
        )
    }
}

#[derive(Debug, Default)]
struct TransientTombstoneState {
    legacy: bool,
    generations: BTreeMap<u64, BTreeSet<String>>,
}

impl TransientTombstoneState {
    fn is_active(&self) -> bool {
        self.legacy || !self.generations.is_empty()
    }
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

struct InboundAcceptDropLogState {
    last_logged_at: tokio::time::Instant,
    suppressed: usize,
    last_used: u64,
}

#[derive(Default)]
struct InboundAcceptDropLogs {
    entries: HashMap<PublicKey, InboundAcceptDropLogState>,
    sequence: u64,
    overflow: u64,
}

/// At most one log line per peer in this interval for dropped authenticated
/// connections; the drops in between are counted and reported on the next line.
const ACCEPT_DROP_LOG_INTERVAL: Duration = Duration::from_secs(10);
const ACCEPT_DROP_LOG_LIMIT: usize = 256;

/// Authenticated sockets whose routing (durable tombstone and roster checks,
/// then the handoff to the peer runtime) may be in flight at once. The
/// listener bounds only connections that have not authenticated yet; this
/// bounds the ones past that point, so a stalled store cannot let open sockets
/// and queued blocking jobs pile up without limit.
const ACCEPT_ROUTING_LIMIT: usize = 64;

type QueuedRemoval = (LocalTombstoneRecord, Option<String>, Option<bool>);

struct AcceptRouterInner {
    /// This computer's computer pairing windows (fed-wire §3.8). The
    /// listener tries its responder order, relay grants for its window's key
    /// are admitted through it, and the management operations drive it.
    cpair: Arc<crate::cpair_runtime::CpairHub>,
    remote_pairing: Arc<crate::remote_pair_runtime::RemotePairHub>,
    grant_publisher: Arc<GrantPublisher>,
    senders: StdMutex<HashMap<PublicKey, mpsc::Sender<AcceptedConnection>>>,
    inbound_accept_drop_logs: StdMutex<InboundAcceptDropLogs>,
    unpaired_goodbye_logs: StdMutex<HashMap<PublicKey, tokio::time::Instant>>,
    transient_tombstones: Arc<TransientTombstones>,
    tombstone_gates: StdMutex<HashMap<PublicKey, Arc<StdMutex<()>>>>,
    transient_roster_refusals: StdMutex<HashSet<PublicKey>>,
    /// Each removal with the binding of the account it was verified for.
    tombstone_retries: StdMutex<HashMap<PublicKey, VecDeque<QueuedRemoval>>>,
    /// The map key is the active retry owner; queued requests are later failed
    /// foreground transitions that must run after that owner releases the key.
    roster_retries: StdMutex<HashMap<PublicKey, VecDeque<RosterRetryRequest>>>,
    grace_retries: StdMutex<HashMap<PublicKey, GraceRetryState>>,
    /// One permit per routing job in flight; see [`ACCEPT_ROUTING_LIMIT`].
    routing_permits: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    grace_retry_spawns: AtomicU64,
    #[cfg(test)]
    grace_retry_finished: Notify,
    #[cfg(test)]
    retry_passes: AtomicU64,
    #[cfg(test)]
    retry_pass_finished: Notify,
    store: Arc<FedStore>,
    roster: Arc<RosterAuthority>,
    local_membership: Option<Arc<LocalMembershipAuthority>>,
    #[cfg(test)]
    before_route_store: StdMutex<Option<OneShotTestHook>>,
}

pub(crate) enum ListenerHandshakeError {
    Preface(std::io::Error),
    /// The source has spent its msg1 tokens; the connection is closed unanswered.
    RateLimited,
    /// The remembered-device path closed the socket without an ordinary session.
    Unpaired,
    Transport(fed_core::transport::TransportError),
    Pairing(String),
    HubSnapshot(String),
}

/// Process-wide cap on inbound connections in their preface/handshake phase.
pub(crate) const LISTENER_HALF_OPEN_CAP: usize = 32;
/// Per-source cap on connections in their preface/handshake phase. This, not
/// the msg1 rate, is what stops one source parking silent connections in
/// every process-wide slot. 5 is exactly the fan-out of a phone dialer that
/// TCP-probes up to 5 candidate addresses in parallel from one source address.
/// It is kept a small fraction of `LISTENER_HALF_OPEN_CAP`: filling all 32
/// slots takes 7 sources (4 sources hold at most 20), and each silent
/// connection is closed after `LISTENER_PREFACE_TIMEOUT`, so they must keep
/// reconnecting to hold the slots.
pub(crate) const LISTENER_SOURCE_HALF_OPEN_CAP: u32 = 5;
/// How long an accepted connection may take to deliver its first 32 bytes
/// (Noise msg1, or a reachability-probe preface) before it is closed
/// unanswered. Dialers write msg1 as soon as their TCP connect completes
/// (this crate's `initiate` in fed-core's transport; the phone client within a
/// millisecond), so a legitimate first record arrives one network trip after
/// accept. On a lossy cellular path a lost msg1 segment waits for TCP's
/// retransmission timeout, which can approach a second; 3 s leaves room for
/// that. It stays well inside the fed-wire §3.4 budget of 10 s from accept
/// to handshake completion (`HANDSHAKE_TIMEOUT`), which still bounds the rest
/// of the handshake.
pub(crate) const LISTENER_PREFACE_TIMEOUT: Duration = Duration::from_secs(3);
/// Sustained handshake rate allowed per source: fed-wire §3.4 "msg1 rate
/// limit: 6/min, burst 12 per source IP", enforced by the responder when the
/// first record arrives.
pub(crate) const MSG1_RATE_PER_MINUTE: u32 = 6;
/// msg1s a source may send back to back before the per-minute rate applies
/// (fed-wire §3.4).
pub(crate) const MSG1_RATE_BURST: u32 = 12;
/// Most sources the listener tracks at once. Each entry is a few dozen bytes,
/// so 4096 entries stay well under a megabyte, while far exceeding the number
/// of distinct hosts a single device legitimately hears from within the two
/// minutes an exhausted bucket takes to refill. At the cap a new source is
/// refused (see `listener_rate`).
pub(crate) const MSG1_SOURCE_TABLE_CAP: usize = 4096;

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
    received_at: tokio::time::Instant,
}

#[derive(Debug, Default)]
struct CandidateSet {
    direct: Vec<DirectCandidate>,
}

// Dial plans built on this thread, so a test can pin one build per candidate
// refresh rather than one per candidate.
#[cfg(test)]
thread_local! {
    static DIAL_PLAN_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct RawConnection {
    stream: BoxedSessionStream,
    noise: NoiseSession,
    local_attempt_id: Option<String>,
    source: CandidateSource,
    carrier: CarrierKind,
    remote_endpoint: RemoteEndpoint,
    hub_attempt: HubHelloAttempt,
}

#[cfg(test)]
const TEST_HUB_ATTEMPT: HubHelloAttempt = HubHelloAttempt {
    role_revision: 0,
    pairing: None,
};

enum DialAttempt {
    Prepared(Box<PreparedSession>),
    Connected(Box<RawConnection>),
    Retry,
    Backoff,
    Shutdown,
}

#[cfg(test)]
impl DialAttempt {
    /// The connection this attempt produced, if any.
    fn connected(self) -> Option<RawConnection> {
        match self {
            DialAttempt::Connected(raw) => Some(*raw),
            _ => None,
        }
    }
}

/// What the connection manager's `run` loop learns before each turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TurnGate {
    Tombstoned,
    /// Restored by a trust import and not yet listed by a signed account
    /// registry snapshot or paired again; refused new sessions.
    RestoreUnconfirmed,
    /// The store couldn't say whether the device was removed or is still
    /// paired. That is no removal: an open session stays, and nothing new is
    /// let in until the store answers.
    Unreadable,
    Membership(PeerMembershipStatus),
}

// Connection-manager lookups that left the async worker for the blocking pool.
// Each costs a thread handoff and usually a SQLite read, so tests pin how many
// one manager step takes. The count is per thread: the lookup's async wrapper
// runs on the test's own thread under a current-thread runtime, so parallel
// tests never see each other's lookups.
#[cfg(test)]
thread_local! {
    static MANAGER_BLOCKING_HOPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

enum DialControlAction {
    ConnectRelay(Box<RelayGrantTicket>),
    Retry(PeerControl),
}

struct PreparedSession {
    limits: Option<crate::settings::LinkLimits>,
    stream: BoxedSessionStream,
    noise: NoiseSession,
    negotiated: NegotiatedSession,
    ours: HelloParams,
    candidate: SessionCandidate,
    source: CandidateSource,
    carrier: CarrierKind,
    /// The own-record stamp sampled before building the hello, and its key maps.
    own_record_hello: OwnRecordHello,
    remote_pairing_generation: Option<u64>,
    hub_pairing: Option<i64>,
    /// Keeps this hello counted until its driver is bound or the attempt is
    /// dropped. Used only to classify hello failure logs.
    settled_hello_log: Option<session_preparation::SettledHelloLog>,
}

/// This struct owns the manager's live session task. Dropping it does not stop
/// the task because the `JoinHandle` is detached and `PeerLink` still keeps a
/// cloned `SessionHandle` after activation. So any code that activates a
/// session must store this value back in `ConnectionManager.active`; otherwise
/// the session keeps running without being closed.
struct ActivePeerSession {
    candidate: SessionCandidate,
    handle: SessionHandle,
    last_heard: Arc<LastHeard>,
    task: tokio::task::JoinHandle<CloseReason>,
    notices: mpsc::Receiver<SessionNotice>,
    carrier: CarrierKind,
    negotiated: NegotiatedSession,
    hub_pairing: Option<i64>,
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

enum SessionNotice {
    RekeyDue(tokio::time::Instant),
}

enum ActiveEvent {
    Prepared(Box<PreparationResult>),
    RelayDialFinished(RelayDialResult),
    SessionClosed(CloseReason),
    RekeyDue(tokio::time::Instant),
    DrainReady,
    Accepted(AcceptedConnection),
    AcceptedClosed,
    Control(PeerControl),
    ControlClosed,
    /// The session task dropped its notice sender. The task's own exit is
    /// reported separately as `SessionClosed`, so this needs no action; the
    /// arm that yields it stops being polled once the channel is closed.
    NoticesClosed,
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionCloseClass {
    Partition,
    Dormant,
    Graceful,
    Rotation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CarrierKind {
    Tcp,
    RelayWs,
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

/// Each faked dormant dial sends one result sender down this channel and
/// resolves with whatever the test sends back. A dropped dial drops its
/// receiver, which the test observes as a closed sender.
#[cfg(test)]
type TestDormantDialAttempts = mpsc::UnboundedSender<oneshot::Sender<Option<RawConnection>>>;

#[derive(Clone)]
struct PeerLinkHandle {
    limits: Arc<StdMutex<Option<crate::settings::LinkLimits>>>,
    state: Arc<StdMutex<PeerLinkState>>,
    changed: Arc<Notify>,
    watches: Arc<StdMutex<HashMap<u64, Arc<cortexkit_fed_client::WatchSession>>>>,
    #[cfg(test)]
    after_snapshot: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    install_count: Arc<std::sync::atomic::AtomicUsize>,
}

enum PeerLinkState {
    Down,
    /// The session accepts new calls. Its generation stays with it through a
    /// transition to `Draining`, so outstanding work remains tied to that session.
    Active {
        handle: SessionHandle,
        generation: u64,
    },
    /// The old session can finish existing work while new calls wait for a replacement.
    Draining {
        handle: SessionHandle,
        generation: u64,
        gate: Arc<DormantDemandGate>,
    },
    Dormant(Arc<DormantDemandGate>),
}

struct DormantDemandGate {
    deadline: StdMutex<Option<Instant>>,
    permits: Arc<Semaphore>,
    demand: Notify,
    #[cfg(test)]
    capacity: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerLinkSendError {
    Closed,
    Busy,
    BodyTooLarge { actual: usize, limit: u64 },
    HeaderTooLarge { actual: usize, limit: usize },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkFrameKind {
    Call,
    Other,
}

enum PeerLinkSnapshot {
    Down,
    ClosedHandle,
    Active(SessionHandle, u64),
    Dormant(Arc<DormantDemandGate>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MutationGateState {
    Open,
    Closed(GateCloseReason),
}

// A peer's ledger epoch is poisoned when this side can no longer trust its
// record of which mutations that epoch executed. A gate closed for that reason
// must never be reopened by reconnect recovery, while gates closed for other
// reasons may be. The variant, not the text shown in health, carries that
// decision, so rewording the diagnostic can't change what reopens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GateCloseReason {
    PoisonedEpoch(String),
    Other(String),
}

#[derive(Clone)]
pub(crate) struct SessionFacts {
    pub session_generation: u64,
    pub peer_incarnation: String,
    pub peer_ledger_epoch: String,
    pub peer_effects_v1: bool,
    pub peer_on_behalf_v1: bool,
    pub peer_call_origin_v1: bool,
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
    restarted_reservations: RestartedReservations,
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

/// Reservations rebuilt from unsettled rows at startup, with their running
/// total, so the capacity check does not sum the map on every admission.
#[derive(Default)]
struct RestartedReservations {
    by_effect: HashMap<EffectRef, u64>,
    /// Each term is a u64, so a u128 sum cannot overflow.
    total_bytes: u128,
}

struct AdmissionSession {
    /// Admission observes the proof; only the transport session owns it.
    release_build: Weak<ReleaseProof>,
    remote_pairing_ended: Option<CancellationToken>,
    handle: SessionHandle,
    generation: u64,
    authority: AuthoritySnapshot,
    facts: SessionFacts,
    /// Current-session serving admission. This can close independently of the
    /// transport fence so a terminal BYE can still be written.
    serving_admission_open: bool,
    catalog_rejected: bool,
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
    Away,
    Draining,
}

struct ProviderGeneration {
    lifecycle: ProviderLifecycle,
    accepted_futures: usize,
    /// How many of `accepted_futures` are watches. They never end by
    /// themselves, so a replacement that waits for running calls leaves them out.
    open_watches: usize,
    serve_terminated: bool,
    force_cancel: CancellationToken,
    /// Cancelled when this generation starts draining, so handlers that never
    /// finish on their own (re-exported watches) stop at once rather than
    /// holding the drain until its deadline.
    drain_started: CancellationToken,
}

impl ProviderGeneration {
    /// Stop admitting new calls through this generation and tell its open
    /// re-exported watches to stop now.
    fn begin_draining(&mut self) {
        self.lifecycle = ProviderLifecycle::Draining;
        self.drain_started.cancel();
    }
}

/// The session generation and the authority generations captured for each org.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthoritySnapshot {
    pub session_generation: u64,
    pub domains: HashMap<String, OrgAuthoritySnapshot>,
}

/// Authority retained by the currently deployed profile/roster dispatch path.
///
/// This compatibility state is deliberately separate from org-domain snapshots;
/// composed carrier activation consumes [`AuthoritySnapshot`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DispatchAuthoritySnapshot {
    pub effective_verified: bool,
    pub device_class: Option<DeviceClass>,
    pub org_grant_exposure: Option<Arc<[ExposeEntry]>>,
    pub static_expose: Arc<[ExposeEntry]>,
    pub exposure_indeterminate: bool,
    pub session_generation: u64,
    pub authority_generation: u64,
    pub capability_generation: u64,
    pub local_membership_generation: u64,
    pub exposure_provenance: ExposureProvenance,
    pub exposure_generation: u64,
    /// Modules this peer has a sharing approval for whose switches are not
    /// known yet (see `SharingRegistry`). Their operations are never
    /// dispatched; refusals for them say "try again", not "not shared".
    pub unavailable_modules: Arc<BTreeSet<String>>,
    pub(crate) restart_offers: Option<declared_operations::RestartOffers>,
    pub declared_grants: Option<Arc<DeclarationGrants>>,
    /// Choices could not be loaded yet. An empty loaded choice set is ready.
    pub(crate) device_access_pending: bool,
    pub(crate) device_enabled: Option<Arc<BTreeSet<crate::device_access::Operation>>>,
    /// Lets the last check pass a call whose own grant did not change, although
    /// `capability_generation` rose. Only a snapshot that admits calls has it.
    pub(crate) grant_lease: Option<GrantLease>,
}

impl DispatchAuthoritySnapshot {
    pub(crate) fn module_unavailable(&self, module: &str) -> bool {
        self.unavailable_modules.contains(module)
    }
}

struct PeerAdmissionState {
    away_since_ms: Option<u64>,
    scope_rename_pending: bool,
    /// Dispatches that took a scope guard: they may run under the peer's
    /// current scope, so a scope rename waits for this to reach zero. A
    /// frame-level guard (`inbound_dispatches` alone) does not count: a call
    /// refused for the pending rename keeps that guard until its refusal is
    /// on the wire, but it never used the scope.
    scope_dispatches: usize,
    tombstoned: bool,
    tombstone_token: CancellationToken,
    /// Reversible roster membership fence. This is separate from the permanent
    /// device tombstone latch and is reset by a later durable grant.
    membership_latched: bool,
    membership_token: CancellationToken,
    roster_entry: Option<RosterEntry>,
    roster_pairing_removed: bool,
    profile_pairing_removed: bool,
    /// The result of the atomic org transport predicate, held until this
    /// generation reaches the final-install authority boundary.
    org_transport_gate: OrgTransportGate,
    gate: MutationGateState,
    gate_generation: u64,
    session: Option<AdmissionSession>,
    rotating: bool,
    session_generation: u64,
    /// Optional compiled org authority. `None` means the static profile is
    /// still authoritative; `Some([])` is an explicit deny-all grant.
    org_grant_exposure: Option<Arc<[ExposeEntry]>>,
    static_expose: Arc<[ExposeEntry]>,
    named_shares: Vec<crate::sharing::Grant>,
    offered_named_shares: Vec<crate::sharing::Grant>,
    draining_offer_modules: Arc<BTreeSet<String>>,
    device_access: Option<device_access::AccessInput>,
    access_projections: [Option<AccessProjection>; ProofLevel::COUNT],
    /// Published with `named_shares`; see
    /// [`DispatchAuthoritySnapshot::unavailable_modules`].
    unavailable_modules: Arc<BTreeSet<String>>,
    share_operations: Arc<[ExposeEntry]>,
    share_generation: u64,
    /// A durable exposure read failed, so `None` must not be interpreted as the
    /// valid static fallback until the stored authority is readable again.
    exposure_indeterminate: bool,
    exposure_provenance: ExposureProvenance,
    /// Trust/transport epoch pinned by established sessions. Unlike static
    /// exposure edits, trust changes must retire the old transport even after
    /// a reversible membership suspension is restored.
    authority_generation: u64,
    /// Rises whenever a grant of this device changes. The last authorization
    /// check before a call is marked running refuses a call whose own grant
    /// changed since it was captured, including one withdrawn and exposed
    /// again; `grant_history` tells that from a change of another grant.
    capability_generation: u64,
    grant_history: grants::GrantHistory,
    offer_capability_generation: u64,
    /// Durable generation of the last installed exposure record. Reconciliation
    /// uses it as the compare-and-swap base to avoid overwriting newer authority.
    exposure_generation: u64,
    /// Identifies the reconcile that owns the provisional phase-2 latch.
    /// Reconciles are serialized by `reconcile_lock`, but the token makes the
    /// phase-4 publish and CAS rollback checks explicit and fail closed.
    latch_owner: Option<u64>,
    pending_exposure_retry: Option<ExposureRetryRequest>,
    exposure_retry_worker_active: bool,
    exposure_retry_owner: Option<Arc<()>>,
    #[cfg(test)]
    exposure_retry_workers_spawned: u64,
    demand_generation: u64,
    demand_capacity: Arc<Semaphore>,
    demand_limit: usize,
    generations: BTreeMap<u64, GenerationObligations>,
    next_provider_generation: u64,
    providers: BTreeMap<u64, ProviderGeneration>,
    next_guard_id: u64,
    guards: GuardTable,
    /// A per-peer set is sufficient because each PeerAdmission owns one peer.
    /// A `None`-stamped mint matches every member and therefore fails closed.
    compaction_active: HashSet<String>,
    /// Epochs observed by live guards or compaction passes. This lets a NULL
    /// guard's resolution recheck every epoch it could have blocked.
    /// Keep these keys conservatively: the durable discovery query includes only
    /// age-eligible bodies, so absence cannot prove that no younger durable work
    /// still refers to an epoch. Retirement needs a complete durable-reference view.
    /// Only test mints leave a guard's epoch unstamped, so production builds
    /// keep no set at all instead of growing one for the process lifetime.
    #[cfg(test)]
    compaction_epochs: HashSet<String>,
    /// In-memory mirror used by the pre-admission check; never query SQLite
    /// while this authority lock is held.
    origin_send_log: OriginSendLogCapacity,
    #[cfg(test)]
    origin_usage_scans: AtomicU64,
    inbound_dispatches: usize,
    /// Test-only: force `mint_guard_locked` to return Busy independently of an
    /// active compaction fence.
    #[cfg(test)]
    test_force_mint_busy: bool,
}

struct AccessProjection {
    class: DeviceClass,
    exposure: Arc<[ExposeEntry]>,
    enabled: Arc<BTreeSet<crate::device_access::Operation>>,
    declared_grants: Option<Arc<DeclarationGrants>>,
}

/// Synchronous authority for privileges tied to one peer session.
/// The lock protects only in-memory state and is never held across I/O or await.
pub(crate) struct PeerAdmission {
    machine_scopes: StdMutex<away::MachineScopes>,
    module_list: StdMutex<away::ModuleList>,
    /// The account service's last word about the device was that it is offline.
    /// Only the dialer uses this, to save a request for a relay that nobody
    /// would come to. It neither grants nor refuses anything.
    offline_at_service: AtomicBool,
    state: StdMutex<PeerAdmissionState>,
    /// For hello failure logs: counts ordinary connections that completed
    /// their hello exchange but have not bound a session driver.
    settled_hellos_for_logging: std::sync::atomic::AtomicUsize,
    poison_published: std::sync::atomic::AtomicBool,
    /// A blocking worker panicked during publication; its change may be durable.
    /// Keep this admission object fenced until the peer runtime is rebuilt.
    publication_failed: AtomicBool,
    /// Distinct from the synchronous authority lock: this async lock spans
    /// durable exposure I/O without blocking admission or authority readers.
    reconcile_lock: Arc<Mutex<()>>,
    reconcile_sequence: AtomicU64,
    #[cfg(test)]
    after_exposure_phase1: StdMutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    #[cfg(test)]
    before_final_start: StdMutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    #[cfg(test)]
    before_inbound_dispatch: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    exposure_context: Option<(PublicKey, Arc<FedStore>)>,
    exposure_retry_shutdown: CancellationToken,
    /// Set when the device was unpaired or its runtime is to be replaced. A
    /// session that waits for its running calls then closes at once.
    runtime_withdrawn: CancellationToken,
    #[cfg(test)]
    exposure_retry_dependency: StdMutex<Option<OneShotTestHook>>,
    #[cfg(test)]
    exposure_retry_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    #[cfg(test)]
    exposure_cas_attempts: AtomicU64,
    reconnect_authority: Option<(PublicKey, Arc<RosterAuthority>)>,
    local_membership: Arc<LocalMembershipAuthority>,
    authority_domains: Arc<AuthorityDomains>,
    peer_static: Option<String>,
    changed: Notify,
    /// Catalog subscribers need exposure and verification changes, not the
    /// guard/provider bookkeeping wakes used by bounded drain waiters.
    catalog_authority_changed: Notify,
    #[cfg(test)]
    authority_snapshot_attempts: AtomicU64,
    #[cfg(test)]
    drain_wait_entered: Notify,
    /// Coalesced wakeups for the per-peer origin body compactor.
    compaction_quiescent: Notify,
    /// Admission-side capacity wakeups share the compactor's bounded schedule.
    compaction_capacity: Notify,
    #[cfg(test)]
    after_compaction_store: StdMutex<Option<TestCompactionPause>>,
    #[cfg(test)]
    after_compaction_spawn: StdMutex<Option<OneShotTestHook>>,
    health: Option<(Arc<HealthState>, PublicKey, String)>,
}

#[cfg(test)]
struct TestCompactionPause {
    entered: oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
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

struct ExposureRetryOwner {
    authority: Arc<PeerAdmission>,
    token: Arc<()>,
}

/// Clears an epoch's in-memory compaction fence on every completion path.
struct CompactionFence {
    authority: Arc<PeerAdmission>,
    epoch: String,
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

/// Mutation guards by id, plus two views derived from them that the admission
/// path reads under the authority lock: the bytes reserved by guards that are
/// not disarmed, and the guard ids carrying each effect. Both views are kept
/// current on every change, so the capacity check and reservation release do
/// not walk every open guard. Every change goes through `insert`, `remove` or
/// the handle returned by `get_mut`, which updates the views when it drops.
#[derive(Default)]
struct GuardTable {
    entries: BTreeMap<u64, GuardEntry>,
    /// Sum of `counted_reservation_bytes` over all entries. Each term is a u64,
    /// so a u128 sum cannot overflow and the capacity check clamps it once.
    live_reservation_bytes: u128,
    /// Guard ids by the effect they carry, whatever their reservation.
    ids_by_effect: HashMap<EffectRef, BTreeSet<u64>>,
    /// Walks over every entry, so tests can show which paths take none.
    #[cfg(test)]
    full_scans: AtomicU64,
    /// Tests recount both views from the entries after every change; a timing
    /// probe with thousands of guards turns that off.
    #[cfg(test)]
    skip_recount: bool,
}

/// Mutable access to one guard entry. Dropping it folds whatever changed into
/// the table's reservation total and effect index.
struct GuardEntryMut<'a> {
    table: &'a mut GuardTable,
    id: u64,
    before_reservation: u64,
    before_had_effect: bool,
}

struct HandlerPermit {
    authority: Arc<PeerAdmission>,
    provider_generation: u64,
    /// The request is a watch, which goes on until somebody ends it.
    watch: bool,
    force_cancel: CancellationToken,
    drain_started: CancellationToken,
    facts: SessionFacts,
}

struct MutationAdmission {
    facts: SessionFacts,
    guard: MutationGuard,
    _capacity: tokio::sync::OwnedSemaphorePermit,
    lane: running_change::LaneHold,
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
    snapshot: DispatchAuthoritySnapshot,
}

pub(crate) struct InboundDispatchGuard {
    authority: Weak<PeerAdmission>,
    /// Whether this guard also counts in `scope_dispatches`.
    scope: bool,
}

struct TransmitToken {
    handle: SessionHandle,
    generation: u64,
}

#[derive(Clone)]
struct ExactSession {
    handle: SessionHandle,
    generation: u64,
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

struct MutationGuard {
    authority: Arc<PeerAdmission>,
    id: u64,
}

struct ProviderSetLease<'a> {
    slot: &'a StdMutex<Option<ProviderSet>>,
    providers: Option<ProviderSet>,
}

#[derive(Clone)]
struct PendingProviderReconcile {
    token: u64,
    session_generation: u64,
    generation: u64,
    modules: Arc<[Arc<RemoteModule>]>,
    attempts: usize,
    /// When to try again what couldn't be registered.
    retry_at: Option<tokio::time::Instant>,
    /// Registrations that this list replaces as soon as no call runs on them,
    /// each with the time at which it is replaced anyway.
    replacements: Vec<(u64, tokio::time::Instant)>,
    #[cfg(test)]
    retry_sleep_counted: bool,
}

#[derive(Default)]
struct ProviderReconcileRetryState {
    next_token: u64,
    pending: Option<PendingProviderReconcile>,
    worker_active: bool,
    worker_owner: Option<Arc<()>>,
}

struct ProviderRetryOwner {
    link: Arc<PeerLink>,
    token: Arc<()>,
}

// Counts catalog translations per thread, so a test can tell whether one ran
// on the calling thread or on the blocking pool.
#[cfg(test)]
thread_local! {
    static CATALOG_TRANSLATIONS_ON_THREAD: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

struct AcceptedPeerCatalog {
    session_generation: u64,
    /// The incarnation of the peer that sent this snapshot, when known. Catalog
    /// generations are ordered per incarnation, so a later session from the
    /// same incarnation must not replace this snapshot with an older one.
    peer_incarnation: Option<String>,
    generation: u64,
    body: Arc<[u8]>,
}

struct PeerLink {
    shared: Arc<Shared>,
    catalog_observation: Arc<Mutex<Option<AcceptedPeerCatalog>>>,
    peer_fp: String,
    session: PeerLinkHandle,
    admission: Arc<PeerAdmission>,
    execution_budget: Arc<ExecutionBudget>,
    share_slot: Arc<share_serving::ShareSlot>,
    effect_registry: Arc<EffectRegistry>,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    pending_status: PendingStatusQueries,
    providers: StdMutex<Option<ProviderSet>>,
    catalog_processing: Arc<Mutex<()>>,
    catalog_parse_permits: Arc<Semaphore>,
    provider_reconcile_retry: StdMutex<ProviderReconcileRetryState>,
    provider_reconcile_wake: Notify,
    #[cfg(test)]
    provider_retry_dependency: StdMutex<Option<OneShotTestHook>>,
    #[cfg(test)]
    provider_retry_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    #[cfg(test)]
    before_provider_reconcile: StdMutex<Option<TestStageWait>>,
    #[cfg(test)]
    after_provider_commit_revalidated: StdMutex<Option<TestCompactionPause>>,
    #[cfg(test)]
    provider_reconcile_retry_attempts: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    provider_reconcile_retry_sleeps: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    provider_reconcile_completed_attempts: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    provider_reconcile_revalidations: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    provider_reconcile_commit_attempts: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    provider_reconcile_commit_refusals: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    fail_next_activation: AtomicBool,
    recovery_lock: Arc<Mutex<()>>,
    recovery_poison: Arc<cortexkit_fed_client::RecoveryPoisonLatch>,
}

type RelayDialResult = Result<(tokio::task::Id, Option<RawConnection>), tokio::task::JoinError>;

const MAX_PENDING_RELAY_DIALS: usize = 2;

/// Why the next dial waits after a session that came to nothing after its hello.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ActivationPause {
    /// One of the two sides turned the session down.
    Refused,
    ConnectionLost,
}

struct ConnectionManager {
    runtime: PeerRuntime,
    link: Arc<PeerLink>,
    backoff: Duration,
    live_offers: Vec<LiveOffer>,
    winning_transport: Option<CandidateSource>,
    has_connected_before: bool,
    withdrawn: bool,
    /// One of the two sides ended the last session because it came to nothing
    /// after its hello: it never opened here, or the peer ended it with
    /// [`MACHINE_UNPROVEN_BYE`] or [`RECOVERY_INCOMPLETE_BYE`]. A session that had
    /// opened resets `backoff`, and an ended session is dialled again at once, so
    /// without a pause of its own the two would connect in a tight loop.
    refused_for_now: AtomicBool,
    /// The pause before the next dial after such an end. It grows until a
    /// session that was open ends in another way.
    refused_backoff: StdMutex<Duration>,
    /// The connection was lost before the last session opened. The next dial
    /// waits as after any failed dial.
    lost_in_activation: AtomicBool,
    /// The restored-device hold has been logged for this peer, so each
    /// refused turn does not log it again.
    restore_hold_logged: bool,
    relay_dials: tokio::task::JoinSet<Option<RawConnection>>,
    relay_pipes: HashMap<tokio::task::Id, String>,
    relay_cancel: CancellationToken,
    /// Set after the first refused grant from a non-admitted device is logged
    /// at WARN; later refusals from it log at debug.
    relay_refusal_logged: bool,
    preparations: tokio::task::JoinSet<Option<PreparedSession>>,
    outbound_preparations: HashSet<tokio::task::Id>,
    /// Candidates that failed to connect, or supplied the hello now in flight.
    /// Keep them excluded until the dial sweep ends so a failed hello cannot
    /// repeatedly send the manager back to the same endpoint.
    attempted_dial_endpoints: Vec<(DirectCandidateKind, Option<String>)>,
    /// The peer came online after the present dial sweep began. If the sweep
    /// fails, the next one starts without a pause.
    came_online: bool,
    /// The service refused the relay in the last dial sweep, because this
    /// computer had asked too often, and named the time after which to ask
    /// again. The pause after the sweep lasts that long.
    relay_retry_after: Option<Duration>,
    /// That has been logged since the last sweep in which it wasn't so.
    relay_limit_logged: bool,
    local_subnets: watch::Receiver<Vec<fed_core::rdv::PrivateSubnet>>,
    #[cfg(test)]
    test_preparation_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    before_hello: Arc<StdMutex<Option<TestStageWait>>>,
    #[cfg(test)]
    before_recovery: StdMutex<Option<TestStageWait>>,
    #[cfg(test)]
    before_final_activation_scan: StdMutex<Option<OneShotTestHook>>,
    #[cfg(test)]
    activation_buffered: Option<Arc<Notify>>,
    #[cfg(test)]
    activation_session_closed: Option<Arc<Notify>>,
    #[cfg(test)]
    relay_grant_attempt: StdMutex<Option<TestRelayGrantAttempt>>,
    #[cfg(test)]
    enter_dormant_count: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    dormant_dial_attempts: StdMutex<Option<TestDormantDialAttempts>>,
    /// Replaces the activated session's handshake hash, so a test can verify
    /// an assertion captured over a fixed hash.
    #[cfg(test)]
    test_handshake_hash: Option<[u8; 32]>,
    /// Makes the next dormant promotion find its grace deadline elapsed just
    /// after activation succeeds, the narrow window a test cannot hit by timing.
    #[cfg(test)]
    dormant_deadline_elapses_after_activation: bool,
}

// The listener bounds unauthenticated Noise handshakes, not authenticated
// sockets waiting for hello. Four slots shared by accepts, relay completions
// and outbound dials leave room for contenders without unbounded hello tasks.
const MAX_PENDING_PREPARATIONS: usize = 4;

struct SessionPreparation {
    shared: Arc<Shared>,
    peer: Arc<Peer>,
    admission: Arc<PeerAdmission>,
    execution_budget: Arc<ExecutionBudget>,
    share_slot: Arc<share_serving::ShareSlot>,
    #[cfg(test)]
    before_hello: Arc<StdMutex<Option<TestStageWait>>>,
}

type PreparationResult = Result<(tokio::task::Id, Option<PreparedSession>), tokio::task::JoinError>;

use cortexkit_fed_client::dial::DIRECT_CANDIDATE_BUDGET;
const TOMBSTONED_BACKOFF: Duration = Duration::from_secs(30);
/// The longest pause that a dialer takes from the account service.
const RELAY_RETRY_AFTER_CAP: Duration = Duration::from_secs(300);
const DUPLICATE_SESSION_BYE: &str = "fed_duplicate_session";
/// Sent when the peer RUNTIME is going away, not when a session turns over.
///
/// The name is accurate here and must stay. The serving forwarder's per-session
/// terminal used to share this spelling and no longer does — it emits
/// `fed_session_closed`, because reading "shutdown" for an ordinary session
/// turnover sends an operator to the wrong subsystem. A sweep that renames
/// every `fed_shutdown` would corrupt this site while fixing that one, and
/// would leave it MORE misleading than before, since it would then disagree
/// with a name that had been made precise elsewhere.
const SHUTDOWN_BYE: &str = "fed_shutdown";
const SNAPSHOT_ABSENT_BYE: &str = "fed_rdv_snapshot_absent";
const FED_REKEY_BYE: &str = "fed_rekey";
const FED_REKEY_NEEDED_BYE: &str = "fed_rekey_needed";

const ORIGIN_COMPACTION_POLL_INTERVAL: Duration = Duration::from_secs(300);
const ORIGIN_COMPACTION_BATCH_ROWS: usize = 128;
const ORIGIN_COMPACTION_MAX_CONSECUTIVE_PASSES: usize = 2;

enum OriginCompactionEpochOutcome {
    Skipped,
    Compacted { rows: usize },
    Failed { error: String },
}

pub struct StartupBufferBudget {
    retained_body_bytes: AtomicU64,
    byte_limit: u64,
}

#[derive(Clone, Copy)]
struct StartupBufferPolicy {
    event_limit: usize,
    session_byte_limit: u64,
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

/// Holds a new session's ordinary frames back until activation finishes:
/// `done` resolves when activation opens serving admission, and recovery's
/// status replies that arrive meanwhile are routed through `pending_status`.
struct StartupBarrier {
    done: oneshot::Receiver<()>,
    pending_status: PendingStatusQueries,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerSessionState {
    Active,
    Closing,
}

/// One established, negotiated session's composition state.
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
    remote_pairing: Option<crate::remote_pair_runtime::Control>,
    /// Cancelled once `remote_pairing` has ended. It stays after that one is dropped, so that a
    /// late pairing message can be told from one on a session that never paired.
    pairing_ended: Option<CancellationToken>,
    pairing_counter: Option<u64>,
    vault_hold: StdMutex<Option<VaultHold>>,
    tombstone_token: CancellationToken,
    membership_token: CancellationToken,
    effect_status_limiter: Arc<Mutex<EffectStatusLimiter>>,
    pending_list_ids: Arc<Mutex<HashSet<u64>>>,
    /// The status answers held while an asked change is still running.
    status_holds: crate::effect_status_hold::SessionHolds,
    startup_buffer_policy: StartupBufferPolicy,
    /// This session's subscriptions. Dropped with the session, which
    /// unsubscribes every module side and releases its limits without frames.
    subscriptions: Arc<crate::subscription::SubscriptionRelay>,
    /// This session's final Noise handshake hash `h`, which the phone's
    /// session assertion is bound to (fed-wire §3.6.1).
    handshake_hash: [u8; 32],
    /// Raised only after this session's own signature verified and, for App
    /// Attest, its counter was durably advanced. It belongs to this session
    /// alone: a new session starts without a proof, and health holds only a
    /// weak reference, so it ends when the session is dropped.
    release_build: Arc<ReleaseProof>,
    /// Whether this session already handled (and logged) an assertion, so
    /// the close-time "not verified" line is not logged a second time.
    session_assertion_handled: AtomicBool,
    /// Whether this session already logged the peer's first status query
    /// (single or list). Set once per session, so a peer checking call
    /// outcomes leaves exactly one INFO line even across reconnects of the
    /// query stream.
    status_reconcile_logged: AtomicBool,
    #[cfg(test)]
    before_attest_counter_cas: StdMutex<Option<OneShotTestHook>>,
    #[cfg(test)]
    test_effect_status_lookup_panics: Arc<AtomicBool>,
    #[cfg(test)]
    before_confirmation_store: StdMutex<Option<OneShotTestHook>>,
    #[cfg(test)]
    before_snapshot_mint: Arc<StdMutex<Option<OneShotTestHook>>>,
    #[cfg(test)]
    startup_buffered: Option<Arc<Notify>>,
    #[cfg(test)]
    snapshot_send_failures: Arc<AtomicU64>,
    #[cfg(test)]
    snapshot_send_attempts: Arc<AtomicU64>,
    #[cfg(test)]
    snapshot_build_attempts: Arc<AtomicU64>,
    #[cfg(test)]
    snapshot_passes_completed: Arc<watch::Sender<u64>>,
    #[cfg(test)]
    session_loop_task_id: Arc<StdMutex<Option<tokio::task::Id>>>,
    #[cfg(test)]
    forwarder_output_wait: Arc<StdMutex<Option<TestStageWait>>>,
    #[cfg(test)]
    inline_forwarder_output_wait: Arc<StdMutex<Option<TestInlineOutputWait>>>,
    #[cfg(test)]
    rotation_refusal_wait: Arc<StdMutex<Option<TestStageWait>>>,
    #[cfg(test)]
    inline_forwarder_output_prefill: Arc<StdMutex<Vec<OutboundCallFrame>>>,
    #[cfg(test)]
    forwarder_output_attempt_order: Arc<StdMutex<Vec<u64>>>,
    #[cfg(test)]
    terminal_delivery_task_id: Arc<StdMutex<Option<tokio::task::Id>>>,
    #[cfg(test)]
    session_close_task_id: Arc<StdMutex<Option<tokio::task::Id>>>,
}

#[derive(Clone, Copy)]
struct VaultHold {
    revision: (u64, u64),
    held: bool,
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

/// State for one in-flight OUTBOUND effect (a local consumer's call we
/// forwarded to the peer).
struct OutboundRegistration {
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    effect: EffectRef,
}

struct OutboundEffect {
    peer_fp: String,
    reply: oneshot::Sender<OutboundReply>,
    mutating: bool,
    written_on: Arc<std::sync::OnceLock<u64>>,
    /// Who waits for the answer to a change. `None` for a pure call.
    caller: Option<running_change::WaitingCaller>,
}

struct OutboundTerminal {
    kind: CallFrameKind,
    binary: bool,
    body: Vec<u8>,
    body_omitted: bool,
}

enum OutboundReply {
    Terminal(OutboundTerminal),
    ReuseRefusal(OutboundTerminal, Arc<Notify>),
    Recovery(RecoverySettlement),
    LocalError(subc_protocol::ErrorBody),
    SentCallLost(subc_protocol::ErrorBody),
}

#[derive(Clone)]
pub(crate) struct RecoveryOwner {
    peer_fp: String,
    admission: Arc<PeerAdmission>,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    /// The rows that this owner's recovery left open. Shared by its clones.
    kept_open: Arc<StdMutex<Vec<running_change::KeptOpen>>>,
}

impl RecoveryAccounting for PeerAdmission {
    fn record_origin_terminal(&self, effect: &EffectRef, bytes: u64) {
        Self::record_origin_terminal(self, effect, bytes);
    }

    fn release_origin_reservation(&self, effect: &EffectRef) {
        Self::release_origin_reservation(self, effect);
    }
}

impl RecoveryWaiters for RecoveryOwner {
    fn matches_peer(&self, peer: &str) -> bool {
        Self::matches_peer(self, peer)
    }

    fn effects(&self) -> Vec<EffectRef> {
        Self::effects(self)
    }

    fn resolve_vacuous(&self, effect: &EffectRef) {
        Self::resolve_vacuous(self, effect);
    }

    fn poison_epoch(&self, epoch: &str) {
        Self::poison_epoch(self, epoch);
    }

    async fn keep_open(&self, effect: &EffectRef) -> bool {
        Self::keep_open(self, effect).await
    }

    async fn deliver(&self, effect: &EffectRef, settlement: RecoverySettlement) {
        Self::deliver(self, effect, settlement).await;
    }
}

/// A session's subscription authority: the peer admission state, pinned to
/// the session generation so a subscription admitted on a session that has
/// since been replaced fails the recheck.
struct SessionSubscriptionAuthority {
    admission: Arc<PeerAdmission>,
    session_generation: u64,
}

const PROVIDER_REGISTRATION_CONCURRENCY: usize = 4;

/// The re-export provider set: one loopback provider connection per
/// (peer, remote module), reconciled against catalog snapshots (§7.3).
struct ProviderSet {
    owner: std::sync::Weak<PeerLink>,
    shared: Arc<Shared>,
    peer_name: String,
    fingerprint: String,
    session: PeerLinkHandle,
    admission: Arc<PeerAdmission>,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    default_deadline_ms: u64,
    roster: (u64, bool),
    mutating_lane: Arc<Mutex<()>>,
    live_recovery: LiveRecovery,
    last_applied_generation: Option<u64>,
    providers: HashMap<String, ProviderEntry>,
    /// Manifest sizes from the last catalog preflight, reused for modules a
    /// later generation leaves unchanged.
    manifest_cache: crate::reexport::ManifestCache,
    #[cfg(test)]
    after_provider_attached: StdMutex<Option<TestStageWait>>,
    #[cfg(test)]
    after_provider_drain_started: StdMutex<Option<TestStageWait>>,
    #[cfg(test)]
    fake_provider_spawn: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    fake_daemon: Arc<FakeDaemonLists>,
    #[cfg(test)]
    registration_attempts: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    reconcile_generations: StdMutex<Vec<u64>>,
    #[cfg(test)]
    registration_probe: Option<Arc<TestRegistrationProbe>>,
}

#[cfg(test)]
struct TestRegistrationProbe {
    entered: AtomicU64,
    release: Semaphore,
}

struct RemovedProviderGuard {
    admission: Arc<PeerAdmission>,
    generation: u64,
    armed: bool,
}

struct ProviderRegistrationGuard {
    admission: Arc<PeerAdmission>,
    generation: u64,
    task_abort: Option<tokio::task::AbortHandle>,
    committed: bool,
}

struct SpawnedProvider {
    entry: ProviderEntry,
    registration: ProviderRegistrationGuard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderReconcileResult {
    Applied,
    /// Everything but the replacement of a registration on which calls run.
    ReplacementWaits,
    Ignored,
    RegistrationFailed,
    SessionReplaced,
}

enum ProviderReconcileStage {
    Ignored,
    Prepared(StagedProviderReconcile),
}

struct StagedProviderReconcile {
    generation: u64,
    spawned: Vec<(String, SpawnedProvider)>,
    registration_failed: bool,
    catalog_reservation: CatalogReservation,
}

struct ProviderTaskTermination {
    admission: Arc<PeerAdmission>,
    generation: u64,
    repair: Option<(std::sync::Weak<PeerLink>, String)>,
}

struct ProviderServeTask<F> {
    inner: Option<std::pin::Pin<Box<F>>>,
    termination: Option<ProviderTaskTermination>,
}

struct ProviderEntry {
    /// The module as the daemon got it last.
    modules_hash: u64,
    /// The version that this registration was made with. The peer's newest list
    /// can have another one while `replacement` waits.
    module_version: String,
    catalog: Arc<providers::ProviderCatalog>,
    /// Ends with this entry, also if the peer's task panics. A registration that
    /// went on would keep its id at the daemon, which then refuses the next one.
    task: tokio_util::task::AbortOnDropHandle<()>,
    stop: Option<ModuleStopHandle>,
    concurrency: Option<fed_core::catalog::WireConcurrency>,
    offer: Arc<providers::CurrentOffer>,
    /// Set while this registration can't carry the peer's newest list and waits
    /// for its running calls before it is replaced.
    replacement: Option<WaitingReplacement>,
    authority_generation: u64,
}

#[derive(Clone, Copy)]
struct WaitingReplacement {
    /// The session whose list needs the replacement. The wait ends with it.
    session: Option<u64>,
    /// The replacement goes ahead at this time even if calls still run.
    by: tokio::time::Instant,
}

#[derive(Clone, Copy)]
enum ProviderStopMode {
    Abort,
    FlushReplies,
}

struct PendingProviderDrain {
    remote_id: String,
    generation: u64,
    reason: &'static str,
    replacing: bool,
    registration: providers::DrainingRegistration,
    handoff: RemovedProviderGuard,
}

/// What a registered re-export provider needs from its subc module
/// connection: in-place catalog updates. Dropping it releases the
/// connection's handle. Production providers hold their `ModuleHandle`; the
/// test fake spawn holds a stand-in, so tests drive the same update branch.
#[async_trait::async_trait]
trait ProviderModuleHandle: Send + Sync {
    async fn catalog_update(
        &self,
        provides: Vec<subc_protocol::manifest::ProviderRole>,
    ) -> Result<(), String>;
}

/// The provider handle of the test fake spawn, which starts no module
/// connection. It refuses the catalog updates that the daemon refuses.
#[cfg(test)]
struct FakeProviderModuleHandle {
    /// Every kind and concurrency that this registration has ever shown.
    seen: StdMutex<HashMap<String, serde_json::Value>>,
    daemon: Arc<FakeDaemonLists>,
}

#[cfg(test)]
#[derive(Default)]
struct FakeDaemonLists {
    /// The lists that the daemon took, from registrations and from updates.
    lists: StdMutex<Vec<Vec<subc_protocol::manifest::ProviderRole>>>,
    /// Refuse every update.
    refuses: AtomicBool,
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

struct OriginCallMetadataVisitor<'a> {
    name_field: &'a str,
}

struct OriginCallFieldSeed<'a> {
    name_field: &'a str,
}

struct OriginCallFieldVisitor<'a> {
    name_field: &'a str,
}

struct OriginCallNameSeed;

struct OriginCallNameVisitor;

#[derive(Default)]
struct ProviderCallEffects {
    ledgered: std::sync::OnceLock<EffectRef>,
    pure: std::sync::OnceLock<(EffectRef, Arc<std::sync::OnceLock<u64>>)>,
}

/// Claims accepted for daemon route handles, plus generations of route binds
/// that are still awaiting display-name lookup before they can be accepted.
#[derive(Default)]
struct RouteClaims {
    entries: HashMap<subc_client_rs::RouteHandle, crate::claims::Attribution>,
    pending_generations: HashMap<subc_client_rs::RouteHandle, u64>,
    next_generation: u64,
}

impl RouteClaims {
    fn begin(&mut self, handle: subc_client_rs::RouteHandle) -> Option<u64> {
        self.entries.remove(&handle);
        self.pending_generations.remove(&handle);
        self.next_generation = self.next_generation.checked_add(1)?;
        self.pending_generations
            .insert(handle, self.next_generation);
        Some(self.next_generation)
    }

    fn reject(&mut self, handle: subc_client_rs::RouteHandle, generation: u64) {
        if self.pending_generations.get(&handle) == Some(&generation) {
            self.pending_generations.remove(&handle);
            self.entries.remove(&handle);
        }
    }
}

/// The ModuleHandler for one re-export provider: a local consumer's request
/// on `fed:<fp>:<module>` becomes an outbound `call` (§8.1), or `subscribe`
/// for a negotiated management watch (§8.9).
struct ReexportHandler {
    session: PeerLinkHandle,
    admission: Arc<PeerAdmission>,
    settings: Option<watch::Receiver<Option<crate::settings::Settings>>>,
    health: Arc<HealthState>,
    peer_name: String,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    store: Arc<FedStore>,
    peer_fp: String,
    /// Names the asker in a refusal that a local program may pass on to a phone.
    this_computer: fed_core::causes::Value,
    remote_module: String,
    /// Surface kind keyed by the loopback route channel selected by the local daemon.
    route_surfaces: Arc<StdMutex<HashMap<u16, CallSurfaceKind>>>,
    vault_callers: StdMutex<HashSet<subc_client_rs::RouteHandle>>,
    route_claims: StdMutex<RouteClaims>,
    claim_names: Option<Arc<ConsumerDispatchShared>>,
    /// The peer's newest list for this module. It can change while calls run,
    /// so a call takes it once and goes by that.
    offer: Arc<providers::CurrentOffer>,
    mutating_lane: Arc<Mutex<()>>,
    /// The peer link's status-reply routing and recovery lock, for settling
    /// an uncertain mutation on the live session.
    live_recovery: LiveRecovery,
    deadline_ms: u64,
    provider_generation: u64,
    #[cfg(test)]
    metadata_parse_count: AtomicU64,
}

/// What a re-export handler needs from its peer link to settle a mutation
/// whose terminal left the outcome uncertain on the live session: the map the
/// session's reader routes `effect_status` results to, and the recovery lock
/// and poison latch reconnect recovery takes, so the two never settle the
/// same row at once.
#[derive(Clone)]
struct LiveRecovery {
    pending_status: PendingStatusQueries,
    recovery_lock: Arc<Mutex<()>>,
    recovery_poison: Arc<cortexkit_fed_client::RecoveryPoisonLatch>,
}

impl LiveRecovery {
    fn new() -> Self {
        Self {
            pending_status: pending_status_queries(),
            recovery_lock: Arc::new(Mutex::new(())),
            recovery_poison: Arc::default(),
        }
    }
}

#[cfg(test)]
#[path = "runtime/qr_pairing_tests.rs"]
pub(crate) mod qr_pairing_tests;

#[cfg(test)]
#[path = "runtime/stand_in_relay_tests.rs"]
pub(crate) mod stand_in_relay;

#[cfg(test)]
pub(crate) use tests::{
    assert_group_free_pairing_access, desktop_held_vault_exchanges, desktop_peer_exchanges,
    held_vault_dispatch_case,
};

#[cfg(test)]
pub(crate) mod tests {
    include!("runtime/tests_01_tests.rs");
    include!("runtime/tests_02_tests.rs");
    include!("runtime/tests_03_tests.rs");
    include!("runtime/tests_04_tests.rs");
    include!("runtime/tests_05_tests.rs");
    include!("runtime/tests_06_tests.rs");
    include!("runtime/tests_07_tests.rs");
    include!("runtime/tests_08_tests.rs");
    include!("runtime/tests_09_tests.rs");
    include!("runtime/tests_10_tests.rs");
    include!("runtime/tests_11_tests.rs");
    include!("runtime/tests_12_tests.rs");
    include!("runtime/tests_13_tests.rs");
    include!("runtime/tests_14_tests.rs");
    #[cfg(feature = "fault-hooks")]
    mod effect_rollback_tests {
        include!("runtime/effect_rollback_tests.rs");
    }
    include!("runtime/federated_claim_regression_tests.rs");
    include!("runtime/origin_watch_tests.rs");
    include!("runtime/away_tests.rs");
    include!("runtime/remote_providers_tests.rs");

    mod local_caller_outcomes {
        include!("runtime/local_caller_outcomes_tests.rs");
    }

    mod catalog_device_class_tests {
        include!("runtime/catalog_device_class_tests.rs");
    }
    mod named_sharing_tests {
        include!("runtime/sharing_tests.rs");
    }
    mod named_sharing_offload_tests {
        include!("runtime/sharing_offload_tests.rs");
    }

    mod phone_vault_tests {
        include!("runtime/phone_vault_tests.rs");
    }
    pub(crate) use phone_vault_tests::{desktop_held_vault_exchanges, held_vault_dispatch_case};

    pub(crate) mod phone_consent_key_tests {
        include!("runtime/phone_consent_key_tests.rs");
    }
    pub(crate) use phone_consent_key_tests::desktop_peer_exchanges;
    mod own_declared_operations_tests {
        include!("runtime/own_declared_operations_tests.rs");
    }
    pub(crate) use own_declared_operations_tests::assert_group_free_pairing_access;

    pub(crate) mod ended_session_tests {
        include!("runtime/ended_session_tests.rs");
    }

    mod grants_tests {
        include!("runtime/grants_tests.rs");
    }

    mod catalog_drop_tests {
        include!("runtime/catalog_drop_tests.rs");
    }

    mod catalog_restart_tests {
        include!("runtime/catalog_restart_tests.rs");
    }

    mod session_assertion_tests {
        include!("runtime/session_assertion_tests.rs");
    }

    mod android_proof_tests {
        include!("runtime/android_proof_tests.rs");
    }

    mod qr_relay_tests {
        include!("runtime/qr_relay_tests.rs");
    }

    mod restart_goodbye_tests {
        include!("runtime/restart_goodbye_tests.rs");
    }

    mod older_session_tests {
        include!("runtime/older_session_tests.rs");
    }

    mod running_change_tests {
        include!("runtime/running_change_tests.rs");
    }

    mod change_confirmation_tests {
        include!("runtime/change_confirmation_tests.rs");
    }
}

/// The session half of peer identity (N1 design §2.3, §3.3, §4.2): what the
/// hello announces, what a peer's hello may change, and what the one accessor
/// serves. Sessions here run the real `prepare_session` against a hand-driven
/// remote over a Noise-connected pipe, on stores paired through the real
/// ceremony.
#[cfg(test)]
mod n1_identity_tests {
    include!("runtime/n1_identity_tests_01_tests.rs");
}

#[cfg(test)]
pub(crate) mod async_progress_probe {
    pub(crate) async fn wait_until(notify: &tokio::sync::Notify, done: impl Fn() -> bool) {
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let mut watchdog = tokio::task::spawn_blocking(move || {
            stop_rx.recv_timeout(std::time::Duration::from_secs(30))
        });
        loop {
            let changed = notify.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if done() {
                let _ = stop_tx.send(());
                return;
            }
            tokio::select! {
                () = &mut changed => {},
                _ = &mut watchdog => panic!("retry completion did not arrive before the anti-hang bound"),
            }
        }
    }

    /// Park synchronous work until an independent task acknowledges a heartbeat.
    /// A separate OS thread releases the park on failure so a blocked executor
    /// cannot also prevent the test's anti-hang bound from running.
    pub(crate) fn probe() -> (
        impl FnOnce() + Send + 'static,
        tokio::sync::oneshot::Receiver<bool>,
    ) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (heartbeat_tx, heartbeat_rx) = tokio::sync::oneshot::channel();
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if heartbeat_rx.await.is_ok() {
                let _ = ack_tx.send(());
            }
        });
        std::thread::spawn(move || {
            let bound = std::time::Duration::from_secs(30);
            let progressed = entered_rx.recv_timeout(bound).is_ok()
                && heartbeat_tx.send(()).is_ok()
                && ack_rx.recv_timeout(bound).is_ok();
            let _ = release_tx.send(());
            let _ = result_tx.send(progressed);
        });
        (
            move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            },
            result_rx,
        )
    }
}

mod account_change;
mod admission;
use admission::*;

async fn run_supervised_blocking<T, F>(
    shared: &Shared,
    label: &'static str,
    work: F,
) -> Result<T, crate::blocking::BlockingTaskFailed>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let shutdown = shared.shutdown.clone();
    crate::blocking::run_blocking_guarded(label, work, move || shutdown.cancel()).await
}

mod audit_retention;
pub use audit_retention::spawn_audit_retention_task;
#[cfg(test)]
use audit_retention::*;

mod authority;
mod away;

mod catalog;
pub(crate) mod computer_approval;
pub(crate) mod declared_operations;
pub(crate) mod federated;
mod sharing;
#[cfg(test)]
pub(crate) use catalog::log_dropped_frames;
pub use catalog::new_catalog_credit_pool;
pub use catalog::new_catalog_parse_permits;
pub use catalog::new_catalog_watch;
pub use catalog::new_startup_buffer_budget;
pub use catalog::seed_catalog_hub;
pub use catalog::spawn_catalog_hub;
use catalog::*;
pub use share_serving::spawn_share_maintenance;
#[path = "runtime/device_access.rs"]
pub mod device_access;
mod device_configuration;
pub(crate) use declared_operations::{DeclarationFence, DeclarationGrants, SessionFence};
pub use sharing::SharingRegistry;

mod compaction;
pub mod companion;
use compaction::*;

mod cpair_dial;
pub(crate) use cpair_dial::cpair_direct_candidates;

mod dial;
pub mod effect_rollback;
#[cfg(test)]
use dial::*;

mod health;
use health::*;

mod hub;
pub(crate) use hub::BusHubRead;
pub mod hub_leave;
pub mod hub_move;
mod hub_notice;
pub(crate) mod hub_provider;
mod hub_sessions;
pub use hub::spawn_hub_pin_refresh;
pub use hub_sessions::{HubSessionGuard, HubSessions, PeerHubAnnouncement};
mod leaf_bridge;
#[cfg(test)]
pub(crate) use hub::{read_hub_identity, refresh_hub_identity, run_hub_pin_refresh_with_idle};
pub use leaf_bridge::{HubAway, LeafBridgeRefusal, LeafBridges};

mod listener;
pub(crate) use listener::inspect_listener_stream;
#[cfg(test)]
use listener::*;
pub use listener::{run_listener, run_managed_listener};

pub(crate) mod leave_teardown;
mod own_computer;
mod own_key;
pub(crate) mod own_proof;
pub(crate) mod phone_management;
pub use own_key::spawn_own_key_record_refresh;
#[cfg(test)]
use own_key::*;

mod peer_defaults;
mod peer_link;
mod peer_restart;
use peer_defaults::*;
use peer_link::*;

mod peer_session;
pub(crate) use peer_session::device_class_identity;
#[cfg(test)]
pub(crate) use peer_session::effect_status_answer;
pub(crate) use peer_session::stamped_peer_harness;
use peer_session::*;

mod providers;
use providers::ModuleOffer;
#[cfg(feature = "fault-hooks")]
pub use providers::RetainedPeerCatalog;
#[cfg(test)]
use providers::*;

mod reexport;
pub(crate) use fed_base::release_proof::{ProofLevel, ReleaseProof};
pub(crate) mod remote_providers;
#[cfg(test)]
use reexport::*;

mod rendezvous;
mod roster_upkeep;
mod sent_offer;
mod shared_identity;
pub use rendezvous::build_runtimes_with_control;
pub(crate) use rendezvous::capture_relay_attempt_receipt;
use rendezvous::*;
use sent_offer::SentOffer;

mod grant_publication;
mod grants;
pub(crate) use grant_publication::{GrantPublication, GrantPublisher};
pub(crate) use grants::GrantLease;

mod running_change;
mod session_preparation;
#[cfg(test)]
use fed_core::{session::exchange_hello_announcing, transport::initiate};
#[cfg(test)]
use session_preparation::*;

pub mod computer_add;
mod device_reads;
pub(crate) mod device_removed;
mod subscriptions;
use subscriptions::*;
pub(crate) mod wake;
use wake::sleep_clock;
