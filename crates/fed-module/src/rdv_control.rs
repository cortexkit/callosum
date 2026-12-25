//! Callosum's serving hooks and local advertisement for rendezvous control.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock},
    time::Duration,
};

use cortexkit_fed_client::control::{
    CandidateAdvertisement, ControlClient, ControlCredential, ControlCredentials, ControlError,
    ControlHooks, ControlStatus, RegistryUpdate, RegistryUpdateView, RelayControlError,
};
use fed_core::time::now_ms as unix_now_ms;
use fed_core::{
    identity::PublicKey,
    profile::RendezvousConfig,
    rdv::{
        is_global_unicast, parse_epoch_push_jws, AccountSigningKeyPin, Candidate, DecimalString,
        DeviceJoinedReceipt, LanCandidate, LocalTombstoneRecord, PrivateSubnet, PublicCandidate,
        RegistryChange, RegistryRow, SignedPayload, FED_SERVE_CAPABILITY,
    },
};
use futures_util::FutureExt;
use mdns_sd::{ServiceDaemon, ServiceInfo};
use serde::{Deserialize, Serialize};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

use crate::{
    account_online::AccountOnline,
    rdv_relay::{RelayControlReceiver, RelayGrantTicket},
    rdv_renew::Renewal,
    runtime::{CandidatePublicationHealth, RendezvousHealth, RendezvousRuntime, Shared},
    secret_source::SignedOut,
    wan_mapping::{
        BoundInterface, IgdPortMapper, NativeIgdPortMapper, ObservedAddressEcho,
        PortMappingController, ReachabilityMemory, ReachabilityProbe, RendezvousAddressEcho,
        StoredReachabilityMemory,
    },
};

#[cfg(test)]
use test_adapters::*;
#[path = "rdv_control/default_route.rs"]
mod default_route;
#[cfg(test)]
#[path = "rdv_control/test_adapters.rs"]
mod test_adapters;

#[path = "rdv_control/device_notices.rs"]
mod device_notices;
#[path = "rdv_control/local_network_refusal.rs"]
mod local_network_refusal;
use local_network_refusal::{LocalNetworkRefusal, LocalSender};

const CAPABILITIES_UPDATE_TIMEOUT: Duration = Duration::from_secs(10);
const DEVICE_APPROVAL_CAPABILITY: &str = "device-approval-v1";

/// The advertiser and dialers share one observed interface view. An empty
/// snapshot keeps LAN dialing closed until an enumeration succeeds.
pub(crate) fn own_private_subnets() -> &'static watch::Sender<Vec<PrivateSubnet>> {
    static SUBNETS: LazyLock<watch::Sender<Vec<PrivateSubnet>>> =
        LazyLock::new(|| watch::channel(Vec::new()).0);
    &SUBNETS
}
// How often the control loop re-enumerates local interfaces to detect an address
// change (e.g. DHCP reassignment). The cadence is deliberately short (tens of
// seconds) so a moved address is re-advertised within a minute, but publication is
// gated on the candidate SET actually changing, so an unchanged set produces no
// traffic -- this is a change detector, not a keepalive.
const CANDIDATE_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RendezvousCredential {
    pub device_token: String,
    pub account_signing_key: AccountSigningKeyPin,
    #[serde(default)]
    pub device_joined: Vec<DeviceJoinedNotice>,
    #[serde(default)]
    pub acked_device_fingerprints: Vec<String>,
    #[serde(default)]
    pub tombstones: Vec<LocalTombstoneRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceJoinedNotice {
    pub fingerprint: String,
    pub x25519_pubkey_hex: String,
    pub name: String,
    pub platform: String,
    pub issued_at_ms: DecimalString,
}
#[cfg(any(test, feature = "fault-hooks"))]
pub use crate::secret_source::files::{load_credential, update_credential, write_credential};

#[cfg(test)]
use crate::secret_source::files::{credential_load_threads, write_credential_locked_with};
#[cfg(test)]
#[path = "rdv_control_shared_helpers_tests.rs"]
mod shared_helpers_tests;

// Other modules' tests share this module's mark-based log reader and its one
// process-wide sink. A second global subscriber would fight over the sink.
// The `fault-hooks` gate (not bare `test`) is what lets the `ck-callosum`
// binary's own unit tests reach the same sink: the binary links the library
// without `cfg(test)`, and the self dev-dependency turns the feature on for
// every test build without touching production builds.
#[cfg(test)]
pub(crate) use test_log::{install_test_logger, test_records_since};

/// Process-wide `tracing` sink for unit tests, shared by every test module
/// (and by the `ck-callosum` binary's tests) in this crate's test builds.
///
/// A test installs the sink once and reads only what was recorded after its
/// own mark. Reads never remove lines: every test in the binary shares this
/// sink and tests run in parallel, so a reading test that cleared the log
/// would take lines another test had emitted but not yet read. Other tests'
/// lines can still appear after a mark, so assertions match on content unique
/// to the test (a peer fingerprint, a name).
///
/// DEBUG is captured only from our own component targets (no `::` in the
/// target): dependency chatter through the `tracing` facade stays out, while
/// the DEBUG lines under test are all emitted with explicit short targets.
#[cfg(any(test, feature = "fault-hooks"))]
pub mod test_log {
    use std::fmt::Write;
    use std::sync::{Arc, LazyLock, Mutex};

    /// One captured `tracing` event: its target, severity and line. The line is
    /// written as in the log file, see [`rendered_line`].
    #[derive(Clone, Debug)]
    pub struct TestLogRecord {
        pub target: String,
        pub level: tracing::Level,
        pub message: String,
    }

    /// A process-wide sink that records every event the filter keeps, so tests
    /// can assert on what the control path SAYS. It is installed as the GLOBAL
    /// subscriber because the lines under test may be emitted from spawned
    /// tasks on other threads, which a thread-scoped subscriber would miss.
    static TEST_LOG: LazyLock<Arc<Mutex<Vec<TestLogRecord>>>> = LazyLock::new(Arc::default);

    struct TestLogLayer(Arc<Mutex<Vec<TestLogRecord>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for TestLogLayer {
        fn enabled(
            &self,
            metadata: &tracing::Metadata<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) -> bool {
            if metadata.is_span() || *metadata.level() <= tracing::Level::INFO {
                return true;
            }
            // Our components log with explicit short targets (`runtime`,
            // `callosum`, ...); dependency crates carry their module path
            // (`hyper::...`), which always contains `::`.
            *metadata.level() == tracing::Level::DEBUG && !metadata.target().contains("::")
        }

        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let message = rendered_line(event);
            self.0.lock().unwrap().push(TestLogRecord {
                target: event.metadata().target().to_owned(),
                level: *event.metadata().level(),
                message,
            });
        }
    }

    /// An event as the log file shows it: the sentence, then each field as
    /// ` name=value`, with quotes around a value that has a space or a quote.
    ///
    /// Panics on a value that a public problem report would drop because it is
    /// not the single lowercase word that the field's name promises. Such a value
    /// is free text, which belongs in `error` or `detail`.
    pub fn rendered_line(event: &tracing::Event<'_>) -> String {
        let mut line = LineVisitor::default();
        event.record(&mut line);
        // Lines of the client crate and of dependencies are not in the report.
        let ours = event
            .metadata()
            .module_path()
            .is_some_and(|path| path.starts_with("fed_") || path.starts_with("ck_callosum"));
        if let Some(value) = line.free_text.filter(|_| ours) {
            panic!(
                "the log line \"{}\" has free text in a public field: {value}",
                line.message
            );
        }
        line.message + &line.fields
    }

    #[derive(Default)]
    struct LineVisitor {
        message: String,
        fields: String,
        free_text: Option<String>,
    }

    impl LineVisitor {
        fn push(&mut self, name: &str, value: &str) {
            if name == "message" {
                self.message = value.to_owned();
                return;
            }
            if cortexkit_doctor::field_kind(name) == Some(cortexkit_doctor::EvidenceKind::Code)
                && !is_code(value)
            {
                self.free_text = Some(format!("{name}={value:?}"));
            }
            if value.is_empty() || value.contains([' ', '"', '\n', '\r', ']']) {
                write!(self.fields, " {name}={value:?}").unwrap();
            } else {
                write!(self.fields, " {name}={value}").unwrap();
            }
        }
    }

    /// The form a problem report requires of a one-word value.
    fn is_code(value: &str) -> bool {
        (1..=64).contains(&value.len())
            && value
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
    }

    impl tracing::field::Visit for LineVisitor {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.push(field.name(), value);
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.push(field.name(), &format!("{value:?}"));
        }
    }

    /// Installs the sink once and returns the current end of the shared log.
    /// A test reads only what was recorded after its own mark.
    pub fn install_test_logger() -> usize {
        use tracing_subscriber::layer::SubscriberExt;
        static INSTALL: std::sync::Once = std::sync::Once::new();
        // Only the first caller installs; every later caller shares the same
        // static sink, so parallel tests all capture into TEST_LOG.
        INSTALL.call_once(|| {
            let subscriber =
                tracing_subscriber::Registry::default().with(TestLogLayer(TEST_LOG.clone()));
            tracing::subscriber::set_global_default(subscriber)
                .expect("no other global subscriber in the unit-test binary");
        });
        TEST_LOG.lock().unwrap().len()
    }

    pub fn test_records_since(mark: usize) -> Vec<TestLogRecord> {
        TEST_LOG.lock().unwrap()[mark..].to_vec()
    }

    /// A second subscriber, to keep alive while a test captures the log of its
    /// own thread.
    ///
    /// While the process has only one subscriber, tracing asks just the thread
    /// that reaches a log call first whether its line is wanted, and keeps that
    /// answer for every thread. A test without a subscriber that reaches the call
    /// first would switch the line off for the test that captures it. With a
    /// second one alive, tracing asks all subscribers.
    pub fn second_subscriber() -> tracing::Dispatch {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    }

    /// The log lines of one test's own thread, up to a level. Lines of tasks that
    /// run on other threads need [`install_test_logger`].
    pub struct CapturedLog {
        records: Arc<Mutex<Vec<TestLogRecord>>>,
        dispatch: tracing::Dispatch,
        _second: tracing::Dispatch,
    }

    impl CapturedLog {
        pub fn up_to(level: tracing::Level) -> Self {
            use tracing_subscriber::layer::SubscriberExt;
            let records = Arc::default();
            let subscriber = tracing_subscriber::Registry::default()
                .with(TestLogLayer(Arc::clone(&records)))
                .with(tracing_subscriber::filter::LevelFilter::from_level(level));
            Self {
                records,
                dispatch: tracing::Dispatch::new(subscriber),
                _second: second_subscriber(),
            }
        }

        /// Captures what `work` logs.
        pub fn during<T>(&self, work: impl FnOnce() -> T) -> T {
            tracing::dispatcher::with_default(&self.dispatch, work)
        }

        /// Captures what this thread logs until the guard is dropped.
        pub fn start(&self) -> tracing::subscriber::DefaultGuard {
            tracing::dispatcher::set_default(&self.dispatch)
        }

        /// The subscriber for a future that is captured with `with_subscriber`.
        pub fn dispatch(&self) -> tracing::Dispatch {
            self.dispatch.clone()
        }

        pub fn records(&self) -> Vec<TestLogRecord> {
            self.records.lock().unwrap().clone()
        }

        /// One `LEVEL target: sentence name=value` line per event.
        pub fn text(&self) -> String {
            self.records()
                .iter()
                .map(|record| format!("{} {}: {}\n", record.level, record.target, record.message))
                .collect()
        }
    }

    #[cfg(test)]
    pub(crate) fn test_log_since(mark: usize) -> Vec<String> {
        test_records_since(mark)
            .into_iter()
            .map(|record| record.message)
            .collect()
    }
}

// Candidate enumeration and NAT mapping are Callosum-only serving concerns.
#[path = "rdv_control/candidates.rs"]
mod candidates;
#[path = "rdv_control/local_network.rs"]
mod local_network;

pub(crate) use candidates::child_command;
pub(crate) use candidates::{bound_interface_for_gateway, qr_lan_hints, InterfaceTable};
pub use candidates::{
    spawn_local_candidate_advertiser, BoundListener, CandidateSet, ListenerFamilies,
    ADVERTISER_SHUTDOWN_TIMEOUT,
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use local_network::take_held_port;
#[cfg(test)]
pub(crate) use local_network::LocalNetworkNeed;
pub use local_network::{bind_startup_listener, DirectListener, LocalNetwork, StartupListener};

use candidates::{CandidatePublicationState, InterfaceCache, InterfaceRecord};

#[cfg(all(test, any(target_os = "linux", windows)))]
use candidates::ipv6_address_flags_by_interface;
#[cfg(all(test, target_os = "linux"))]
use candidates::record_linux_ipv6_row;
#[cfg(test)]
use candidates::INTERFACE_ENUMERATION_FORBIDDEN;
#[cfg(all(test, windows))]
use candidates::{add_deprecated_ipv6, classify_windows_ipv6_flags};
#[cfg(test)]
use candidates::{
    advertiser_refresh, cache_inventory_lan_addrs, candidate_advertisement_from_listen_addr,
    candidates_from_interface_table, classify_linux_ipv6_flags, enumerate_interface_table,
    enumerate_local_candidates_with, group_by_interface, interface_records, interface_table,
    ipv4_netmask, ipv6_prefix_len, is_carrier_grade_nat, is_lan_advertisable,
    local_candidate_advertisement, local_candidate_advertisement_from_table, network_interfaces,
    parse_ipv6_address_flags_by_interface, prioritize_mapped_public_candidate,
    private_subnets_from_interface_table, publish_candidates_around_mapping_refresh,
    publish_changed_local_candidates, publish_private_subnets, refresh_local_candidates_with,
    retain_listener_families, run_local_candidate_advertiser, without_alias_label,
    CandidateEnumerationError, CandidatePublicationMode, Ipv4Subnet, Ipv6AddressFlagsByInterface,
    Ipv6Network, ListedAddress, ListedNetwork, LocalMdnsPublisher, MdnsAdvertisement,
    MdnsPublicationOutcome, MdnsPublisher, NetworkInterface, CANDIDATE_ENUMERATION_FAILURE_BOUND,
};
#[cfg(test)]
use local_network::{
    bind_candidate_socket, hold_first_free, listen_addresses, listen_on_socket, ListenStage,
};

pub fn spawn_control_client(
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    mut relay_requests: RelayControlReceiver,
    mut candidate_updates: watch::Receiver<CandidateSet>,
    renewal: Arc<Renewal>,
) -> Option<tokio::task::JoinHandle<()>> {
    let config = shared.profile.rendezvous.clone()?;
    Some(tokio::spawn(async move {
        let host = CallosumControl {
            shared: &shared,
            runtime: &runtime,
        };
        let credentials = Arc::new(CallosumCredentials(Arc::clone(&shared)));
        let client = ControlClient::new(
            &config,
            shared.keypair.as_ref(),
            shared.keypair.as_ref(),
            credentials,
            &host,
            &shared.shutdown,
        );
        client
            .run(&renewal, &mut relay_requests, Some(&mut candidate_updates))
            .await;
        host.account_online().clear();
    }))
}

struct CallosumCredentials(Arc<Shared>);

impl ControlCredentials for CallosumCredentials {
    fn credential(&self) -> Result<ControlCredential, ControlError> {
        let secrets = self.0.secrets().map_err(ControlError::LocalCredential)?;
        let Some(credential) = secrets
            .optional_authentication_credential()
            .map_err(ControlError::LocalCredential)?
        else {
            if let Ok(Some(reason)) = secrets.signed_out() {
                self.0.health.set_rendezvous(signed_out_health(reason));
            }
            return Err(ControlError::NotEnrolled);
        };
        Ok(control_credential(credential))
    }

    fn enrollment_changes(&self) -> Option<watch::Receiver<()>> {
        self.0
            .secrets()
            .ok()
            .map(|secrets| secrets.enrollment_changes())
    }

    fn current_token(&self) -> Result<String, ControlError> {
        self.0
            .secrets()
            .and_then(|secrets| secrets.token())
            .map_err(ControlError::LocalCredential)
    }

    fn waiting_for_approval(&self) -> Result<bool, ControlError> {
        self.0
            .secrets()
            .and_then(|secrets| {
                crate::rdv_pending::saved_request(secrets.as_ref(), &self.0.keypair)
            })
            .map(|request| {
                let unreadable = request == crate::rdv_pending::SavedRequest::Unreadable;
                self.0.health.set_saved_request_unreadable(unreadable);
                request.holds_account()
            })
            .map_err(|error| ControlError::Store(crate::secret_source::client_store_error(error)))
    }
}

fn control_credential(credential: RendezvousCredential) -> ControlCredential {
    ControlCredential {
        device_token: credential.device_token,
        account_signing_key: credential.account_signing_key,
    }
}

fn signed_out_health(reason: SignedOut) -> RendezvousHealth {
    match reason {
        SignedOut::AccountDeleted => RendezvousHealth::AccountDeleted,
        SignedOut::DeviceRemoved => RendezvousHealth::DeviceRemoved,
    }
}

struct CallosumControl<'a> {
    shared: &'a Arc<Shared>,
    runtime: &'a RendezvousRuntime,
}

impl CallosumControl<'_> {
    fn account_online(&self) -> &AccountOnline {
        &self.shared.store.management_signals.account_online
    }
}

#[async_trait::async_trait]
impl ControlHooks for CallosumControl<'_> {
    type Candidates = CandidateSet;

    fn begin_reconnect(&self) -> u64 {
        // A session that ends for a new sign-in reports no status, so the
        // former account's state is dropped here at the latest.
        self.account_online().clear();
        self.runtime.begin_control_reconnect()
    }

    async fn commit_reconnect(&self, generation: u64) -> Result<(), ControlError> {
        commit_reconnect_resync(self.runtime, generation).await
    }

    fn status(&self, status: ControlStatus) {
        if status != ControlStatus::Connected {
            self.account_online().clear();
        }
        self.shared.health.set_rendezvous(match status {
            ControlStatus::NotEnrolled => RendezvousHealth::NotEnrolled,
            // Nobody can approve a request that this computer can't read.
            ControlStatus::WaitingForApproval if self.shared.health.saved_request_unreadable() => {
                RendezvousHealth::Unreachable
            }
            ControlStatus::WaitingForApproval => RendezvousHealth::WaitingForApproval,
            ControlStatus::Connected => RendezvousHealth::Connected,
            // A computer reads its proxy itself, so nobody has to provide one.
            ControlStatus::Unreachable | ControlStatus::ProxyNotProvided => {
                RendezvousHealth::Unreachable
            }
            ControlStatus::ProxyFault(fault) => RendezvousHealth::ProxyFault(fault),
            ControlStatus::Refused | ControlStatus::NoCommonVersion(_) => RendezvousHealth::Refused,
            ControlStatus::AccountKeyMismatch => RendezvousHealth::AccountKeyMismatch,
        });
    }

    async fn terminal(
        &self,
        account: &str,
        reason: cortexkit_fed_client::renewal::TerminalReason,
    ) -> bool {
        self.account_online().clear();
        if reason == cortexkit_fed_client::renewal::TerminalReason::AccountDeleted {
            sign_out_deleted_account(self.shared, account.to_owned()).await;
            // The deleted credential is fenced. The unjoined control loop
            // parks until a later sign-in wakes the existing enrollment watch.
            return true;
        }
        false
    }

    async fn device_removed(&self, _account: &str, bearer: &str) -> bool {
        let Ok(secrets) = self.shared.secrets() else {
            return false;
        };
        let health = Arc::clone(&self.shared.health);
        let bearer = bearer.to_owned();
        crate::blocking::run_blocking("removed computer sign-out", move || {
            if secrets.sign_out_removed_computer(&bearer) {
                health.set_rendezvous(RendezvousHealth::DeviceRemoved);
            }
            // The local operation that found the removal may have signed out
            // already. A newer sign-in keeps its connection.
            matches!(secrets.optional_authentication_credential(), Ok(None))
        })
        .await
        .unwrap_or_else(|error| {
            tracing::error!(target: "rdv-control", %error, "could not sign out the removed computer");
            false
        })
    }

    fn credential_error(&self, invalid: bool) {
        self.shared.health.set_rendezvous_credential_error(invalid);
    }

    fn candidate_producer_closed(&self) {
        self.shared
            .health
            .set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);
    }

    async fn apply_registry(
        &self,
        binding: Option<&str>,
        _local: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), ControlError> {
        match update.into_view() {
            RegistryUpdateView::Snapshot {
                server_seq,
                rows,
                retained,
            } => {
                let store = Arc::clone(&self.shared.store);
                blocking_control_unit(move || store.rdv_prune_device_notice_marks(unix_now_ms()))
                    .await?
                    .map_err(|e| {
                        ControlError::Protocol(format!("prune device notice marks: {e}"))
                    })?;
                if !self
                    .runtime
                    .apply_registry_snapshot_retaining(
                        &rows,
                        server_seq,
                        binding.map(str::to_owned),
                        &retained,
                    )
                    .await
                {
                    return Err(ControlError::RegistrySnapshotNotDurable);
                }
                self.account_online().replace(binding, &rows);
            }
            RegistryUpdateView::Delta {
                server_seq,
                change,
                row,
            } => {
                if matches!(change, RegistryChange::Removed) {
                    let peer = PublicKey::from_hex(&row.x25519_pubkey_hex).map_err(|e| {
                        ControlError::Protocol(format!("registry row has invalid public key: {e}"))
                    })?;
                    let binding = binding.map(str::to_owned);
                    self.runtime
                        .withdraw_registry_peer(peer, binding)
                        .await
                        .map_err(|error| {
                            ControlError::Protocol(format!(
                                "registry withdrawal task failed: {error}"
                            ))
                        })?
                        .map_err(|_| ControlError::RegistryDeltaNotDurable)?;
                    self.account_online().remove(peer);
                } else {
                    self.runtime
                        .apply_registry_row_bound(
                            &row,
                            server_seq,
                            binding.map(str::to_owned),
                            Some(change),
                        )
                        .await
                        .map_err(|error| {
                            tracing::warn!(target: "rdv-control", peer_id = %row_fingerprint(&row),
                                %error,
                                "could not save a change from the account's device list");
                            ControlError::RegistryDeltaNotDurable
                        })?;
                    self.account_online().update(binding, &row);
                }
            }
            // This leaves the shown connection state alone: an old tombstone can
            // arrive after the row of a computer that joined again. A removal
            // also comes as a change of the device list, handled above.
            RegistryUpdateView::Tombstone(record) => {
                let binding = binding.map(str::to_owned);
                if !self.runtime.apply_tombstone_bound(&record, binding).await {
                    return Err(ControlError::TombstoneNotDurable);
                }
            }
        }
        Ok(())
    }

    async fn snapshot_row_committed(&self, row: &RegistryRow) {
        self.runtime.notify_registry_row(row).await;
    }

    fn peer_name(&self, peer: PublicKey) -> &str {
        self.shared
            .profile
            .peers
            .iter()
            .find(|entry| entry.public_key == peer)
            .map_or("unconfigured", |entry| entry.name.as_str())
    }

    fn self_capabilities(
        &self,
        capabilities: &[String],
        config: &RendezvousConfig,
        bearer: &str,
        shutdown: &CancellationToken,
    ) {
        announce_capabilities(capabilities, &config.control_url, bearer, shutdown);
    }

    async fn notice(
        &self,
        binding: Option<&str>,
        payload: SignedPayload,
    ) -> Result<bool, ControlError> {
        match payload {
            SignedPayload::DeviceJoined(joined) => {
                let pubkey =
                    PublicKey::from_hex(&joined.device.x25519_pubkey_hex).map_err(|e| {
                        ControlError::Protocol(format!("device_joined has invalid public key: {e}"))
                    })?;
                let store = Arc::clone(&self.shared.store);
                blocking_control_unit(move || {
                    store.rdv_insert_join_notice(
                        &joined.join_event_id,
                        pubkey,
                        &joined.device.name,
                        &joined.device.platform,
                        joined.issued_at_ms.as_str(),
                        &joined.device.enrollment_id,
                    )
                })
                .await?
                .map_err(|e| ControlError::Protocol(format!("persist device_joined: {e}")))?;
            }
            SignedPayload::DeviceJoinedReceipt(receipt) => {
                handle_join_receipt(self.shared, &receipt).await?;
            }
            SignedPayload::EpochPush(push) => {
                let claims = parse_epoch_push_jws(&push.jws).map_err(|error| {
                    ControlError::Protocol(format!("epoch push payload refused: {error}"))
                })?;
                if let crate::runtime::EpochPushDisposition::Refused = self
                    .runtime
                    .apply_epoch_push(self.shared.keypair.public(), claims)
                    .await
                {
                    tracing::error!(target: "rdv-control", "epoch push refused; no new authority was admitted");
                }
            }
            notice => {
                device_notices::record_and_log(self.shared, binding, &notice).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn ack_outbox(&self) -> Result<Vec<String>, ControlError> {
        read_join_ack_outbox(self.shared).await
    }

    fn ack_outbox_changes(&self) -> Option<watch::Receiver<u64>> {
        Some(
            self.shared
                .store
                .management_signals
                .join_ack_outbox_changes(),
        )
    }

    async fn has_pending_join_acks(&self) -> Result<bool, ControlError> {
        let store = Arc::clone(&self.shared.store);
        blocking_control_unit(move || store.rdv_ack_outbox_pending())
            .await?
            .map_err(|error| {
                ControlError::Protocol(format!("read rendezvous ack outbox status: {error}"))
            })
    }

    async fn candidate_exchange_allowed(&self, peer: PublicKey, offer: bool) -> bool {
        let allowed = candidate_exchange_allowed(self.shared, self.runtime, peer).await;
        if offer && !allowed {
            self.shared.health.observe_unverified_offer_drop();
        }
        allowed
    }

    fn asks_for_candidates(&self, peer: PublicKey) -> bool {
        self.runtime.effective_verified(peer) == Some(true)
    }

    fn live_candidates_send_ready(&self, peer: PublicKey) -> bool {
        self.runtime.live_candidates_send_ready(peer)
    }

    fn try_live_candidates(&self, peer: PublicKey, candidates: Vec<Candidate>) -> bool {
        self.runtime
            .apply_live_candidates(peer, candidates)
            .now_or_never()
            .is_some()
    }

    async fn before_relay_open(&self, peer: PublicKey) -> Result<(), RelayControlError> {
        let store = Arc::clone(&self.shared.store);
        let removed = move || {
            Ok::<_, cortexkit_store::StoreError>(
                store.rdv_is_tombstoned(peer)?
                    || store
                        .roster_entry(peer)?
                        .is_some_and(|entry| entry.gone_from_account),
            )
        };
        match blocking_control_unit(removed).await {
            Ok(Ok(false)) => Ok(()),
            _ => Err(RelayControlError::AdmissionRefused),
        }
    }

    async fn capture_relay_attempt(
        &self,
        mut ticket: RelayGrantTicket,
    ) -> Result<RelayGrantTicket, ControlError> {
        bind_relay_account(self.shared, &mut ticket).await?;
        let store = Arc::clone(&self.shared.store);
        blocking_control_unit(move || {
            crate::runtime::capture_relay_attempt_receipt(&store, &mut ticket);
            ticket
        })
        .await
    }

    async fn unsolicited_grant(&self, mut ticket: RelayGrantTicket) {
        if bind_relay_account(self.shared, &mut ticket).await.is_ok() {
            self.runtime.apply_relay_grant(ticket).await;
        }
    }
}

async fn bind_relay_account(
    shared: &Arc<Shared>,
    ticket: &mut RelayGrantTicket,
) -> Result<(), ControlError> {
    let secrets = shared.secrets().map_err(ControlError::LocalCredential)?;
    let account = ticket.account_id().to_owned();
    let lifetime = blocking_control_unit({
        let account = account.clone();
        move || secrets.relay_account_lifetime(&account)
    })
    .await?
    .map_err(ControlError::LocalCredential)?
    .ok_or(ControlError::NotEnrolled)?;
    let shared = Arc::downgrade(shared);
    ticket.bind_account_lifetime(lifetime, move |reason| {
        if reason == cortexkit_fed_client::renewal::TerminalReason::AccountDeleted {
            if let Some(shared) = shared.upgrade() {
                tokio::spawn(async_account_sign_out(shared, account.clone()));
            }
        }
    });
    Ok(())
}

async fn async_account_sign_out(shared: Arc<Shared>, account: String) {
    sign_out_deleted_account(&shared, account).await;
}

async fn sign_out_deleted_account(shared: &Arc<Shared>, account: String) {
    let Ok(secrets) = shared.secrets() else {
        return;
    };
    let health = Arc::clone(&shared.health);
    if let Err(error) = crate::blocking::run_blocking("account deletion sign-out", move || {
        if secrets.sign_out_deleted_account(&account) {
            health.set_rendezvous(RendezvousHealth::AccountDeleted);
        }
    })
    .await
    {
        tracing::error!(target: "rdv-control", %error, "could not sign out the deleted account");
    }
}

/// Decode the account claim from a device bearer without relying on the local clock.
pub fn decode_device_token_account_id(token: &str) -> Result<String, String> {
    cortexkit_fed_client::control::decode_device_token_account_id(token)
        .map_err(|error| error.to_string())
}

async fn read_join_ack_outbox(shared: &Arc<Shared>) -> Result<Vec<String>, ControlError> {
    let store = Arc::clone(&shared.store);
    let rows = blocking_control_unit(move || store.rdv_ack_outbox())
        .await?
        .map_err(|e| ControlError::Protocol(format!("read rendezvous ack outbox: {e}")))?;
    Ok(rows.into_iter().map(|row| row.join_event_id).collect())
}

fn log_abandoned_capabilities_update() {
    tracing::debug!(target: "rdv-control", "rendezvous capabilities update abandoned at shutdown");
}

fn row_fingerprint(row: &RegistryRow) -> String {
    PublicKey::from_hex(&row.x25519_pubkey_hex)
        .map_or_else(|_| "invalid key".to_owned(), |key| key.fingerprint())
}

async fn commit_reconnect_resync(
    runtime: &RendezvousRuntime,
    generation: u64,
) -> Result<(), ControlError> {
    runtime
        .mark_org_resync_required(generation)
        .await
        .map_err(|error| {
            tracing::error!(target: "rdv-control", %error,
                "could not record that the rows of the organization must be read again");
            ControlError::RosterResyncNotDurable
        })
}

async fn blocking_control_unit<T, F>(operation: F) -> Result<T, ControlError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    // Await each operation before the continuing handler processes its next
    // message. Cancellation can detach a started worker, so any store write and
    // publication that must be atomic belong together inside the closure.
    crate::blocking::run_blocking("rendezvous control store", operation)
        .await
        .map_err(|error| ControlError::Protocol(format!("blocking control work failed: {error}")))
}

async fn handle_join_receipt(
    shared: &Arc<Shared>,
    receipt: &DeviceJoinedReceipt,
) -> Result<(), ControlError> {
    handle_join_receipt_with(shared, receipt, || {}).await
}

async fn handle_join_receipt_with<F>(
    shared: &Arc<Shared>,
    receipt: &DeviceJoinedReceipt,
    before_store: F,
) -> Result<(), ControlError>
where
    F: FnOnce() + Send + 'static,
{
    let store = Arc::clone(&shared.store);
    let join_event_id = receipt.join_event_id.clone();
    blocking_control_unit(move || {
        before_store();
        store.rdv_mark_join_receipt(&join_event_id, unix_now_ms())
    })
    .await?
    .map_err(|e| ControlError::Protocol(format!("persist device_joined receipt: {e}")))?;
    Ok(())
}

async fn candidate_exchange_allowed(
    shared: &Shared,
    runtime: &RendezvousRuntime,
    peer: PublicKey,
) -> bool {
    runtime.refresh_roster_entry_from_store(peer).await;
    runtime.effective_verified(peer) == Some(true) || pairing_window_open(shared, peer).await
}

async fn pairing_window_open(shared: &Shared, peer: PublicKey) -> bool {
    let store = Arc::clone(&shared.store);
    match blocking_control_unit(move || {
        store.rdv_pairing_window_open(&peer.to_hex(), unix_now_ms())
    })
    .await
    {
        Ok(Ok(open)) => open,
        error => {
            tracing::warn!(target: "rdv-control", peer_id = %peer.fingerprint(), error = ?error,
                "could not look up the pairing window of a device");
            false
        }
    }
}

fn needs_computer_capabilities_update(capabilities: &[String]) -> bool {
    [FED_SERVE_CAPABILITY, DEVICE_APPROVAL_CAPABILITY]
        .iter()
        .any(|required| !capabilities.iter().any(|capability| capability == required))
}
pub(crate) fn device_update_url(control_url: &str, path: &str) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(control_url).map_err(|error| error.to_string())?;
    let scheme = match url.scheme() {
        "wss" | "https" => "https",
        "ws" | "http" => "http",
        other => return Err(format!("unsupported control URL scheme {other}")),
    };
    url.set_scheme(scheme)
        .map_err(|_| "could not set HTTP scheme".to_string())?;
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

pub(crate) fn device_update_client() -> Result<reqwest::Client, reqwest::Error> {
    cortexkit_fed_client::internet::http_client_builder()
        .timeout(CAPABILITIES_UPDATE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

fn announce_capabilities(
    current: &[String],
    control_url: &str,
    device_token: &str,
    shutdown: &tokio_util::sync::CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    if !needs_computer_capabilities_update(current) {
        return None;
    }

    let mut capabilities = current.to_vec();
    capabilities.push(FED_SERVE_CAPABILITY.to_string());
    capabilities.push(DEVICE_APPROVAL_CAPABILITY.to_string());
    capabilities.sort_unstable();
    capabilities.dedup();
    if capabilities.len() > 8 {
        tracing::warn!(target: "rdv-control",
            "cannot add computer capabilities to rendezvous: the sorted union exceeds eight tokens"
        );
        return None;
    }
    let url = match device_update_url(control_url, "/v1/device/capabilities") {
        Ok(url) => url,
        Err(error) => {
            tracing::warn!(target: "rdv-control", %error,
                "could not build the address for the capabilities update to the rendezvous");
            return None;
        }
    };
    let device_token = device_token.to_string();
    let shutdown = shutdown.clone();

    // This detached request is deliberately bounded so an HTTP refusal or a
    // stalled endpoint cannot interrupt the authenticated control websocket.
    // It also stops at daemon shutdown rather than outliving it. A `ws://`
    // control URL maps to plain `http://` here, which carries the bearer token
    // in clear; profile validation allows `ws://` only for a loopback host.
    Some(tokio::spawn(async move {
        let client = match device_update_client() {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(target: "rdv-control", %error,
                    "could not build the client for the capabilities update to the rendezvous");
                return;
            }
        };
        let request = client
            .put(url)
            .bearer_auth(device_token)
            .json(&serde_json::json!({"capabilities": capabilities}))
            .send();
        let response = tokio::select! {
            () = shutdown.cancelled() => {
                log_abandoned_capabilities_update();
                return;
            }
            response = tokio::time::timeout(CAPABILITIES_UPDATE_TIMEOUT, request) => response,
        };
        let response = match response {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                tracing::warn!(target: "rdv-control", %error,
                    "the capabilities update to the rendezvous failed");
                return;
            }
            Err(_) => {
                tracing::warn!(target: "rdv-control", "rendezvous capabilities update timed out");
                return;
            }
        };
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            tracing::info!(target: "rdv-control",
                "the rendezvous does not support capability updates yet; will retry on the next control connection");
        } else if !status.is_success() {
            tracing::warn!(target: "rdv-control", status_code = status.as_u16(),
                "the rendezvous refused the capabilities update; will retry on the next control connection");
        } else {
            tracing::info!(target: "rdv-control", capabilities = ?capabilities,
                "the rendezvous accepted the capabilities update");
        }
    }))
}

#[cfg(test)]
pub(crate) use tests::deliver_paired_rename_delta;

#[cfg(test)]
mod tests {
    include!("rdv_control/rdv_control_tests.rs");
}
