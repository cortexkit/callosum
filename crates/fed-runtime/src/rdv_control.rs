//! Callosum's serving hooks and local advertisement for rendezvous control.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use cortexkit_fed_client::control::{
    CandidateAdvertisement, ControlClient, ControlCredential, ControlCredentials, ControlError,
    ControlHooks, ControlStatus, RegistryUpdate, RegistryUpdateView, RelayControlError,
};
use cortexkit_fed_client::renewal::ReplacedBy;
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
#[path = "rdv_control/computer_added.rs"]
mod computer_added;
#[path = "rdv_control/default_route.rs"]
mod default_route;
#[cfg(test)]
#[path = "rdv_control/test_adapters.rs"]
mod test_adapters;

#[path = "rdv_control/device_notices.rs"]
mod device_notices;
#[path = "rdv_control/local_network_refusal.rs"]
mod local_network_refusal;
#[path = "rdv_control/removal_other_list.rs"]
mod removal_other_list;
use local_network_refusal::{LocalNetworkRefusal, LocalSender};

const CAPABILITIES_UPDATE_TIMEOUT: Duration = Duration::from_secs(10);
const DEVICE_APPROVAL_CAPABILITY: &str = "device-approval-v1";
/// What every computer announces: the calls it takes, the notices it stores, and how it reads the
/// lists of joins and removals.
const COMPUTER_CAPABILITIES: [&str; 5] = [
    FED_SERVE_CAPABILITY,
    DEVICE_APPROVAL_CAPABILITY,
    cortexkit_fed_client::approvals::APPROVAL_ROWS_CAPABILITY,
    fed_core::rdv::COMPUTER_ADDED_CAPABILITY,
    fed_core::rdv::ADDED_VOUCH_CAPABILITY,
];

/// The advertiser and dialers share one observed interface view. An empty
/// snapshot keeps LAN dialing closed until an enumeration succeeds.
#[cfg(not(test))]
pub(crate) fn own_private_subnets() -> &'static watch::Sender<Vec<PrivateSubnet>> {
    static SUBNETS: std::sync::LazyLock<watch::Sender<Vec<PrivateSubnet>>> =
        std::sync::LazyLock::new(|| watch::channel(Vec::new()).0);
    &SUBNETS
}

/// In unit tests each thread, and so each test, has a view of its own. A changed view ends the
/// pause of every dialer that shares it, also of those in the tests that run beside this one.
#[cfg(test)]
pub(crate) fn own_private_subnets() -> &'static watch::Sender<Vec<PrivateSubnet>> {
    thread_local! {
        static SUBNETS: &'static watch::Sender<Vec<PrivateSubnet>> =
            Box::leak(Box::new(watch::channel(Vec::new()).0));
    }
    SUBNETS.with(|subnets| *subnets)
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
pub use crate::secret_source::files::{load_credential, write_credential};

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

#[cfg(any(test, feature = "fault-hooks"))]
pub use fed_base::test_log;

// Candidate enumeration and NAT mapping are Callosum-only serving concerns.
#[path = "rdv_control/candidates.rs"]
mod candidates;
#[path = "rdv_control/local_network.rs"]
mod local_network;

pub use candidates::child_command;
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
    only_lacks_addresses, parse_ipv6_address_flags_by_interface,
    prioritize_mapped_public_candidate, private_subnets_from_interface_table,
    publish_candidates_around_mapping_refresh, publish_changed_local_candidates,
    publish_private_subnets, refresh_local_candidates_with, retain_listener_families,
    run_local_candidate_advertiser, without_alias_label, CandidateEnumerationError,
    CandidatePublicationMode, Ipv4Subnet, Ipv6AddressFlagsByInterface, Ipv6Network, ListedAddress,
    ListedNetwork, LocalMdnsPublisher, MdnsAdvertisement, MdnsPublicationOutcome, MdnsPublisher,
    NetworkInterface, CANDIDATE_ENUMERATION_FAILURE_BOUND,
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
    if let Ok(secrets) = shared.secrets() {
        secrets.track_removal_other_snapshots(&shared.roster);
        secrets.track_account_moves(&runtime);
    }
    let config = shared.profile.rendezvous.clone()?;
    let shutdown = shared.shutdown.clone();
    Some(spawn_needed_until_shutdown(shutdown, async move {
        let host = CallosumControl::new(&shared, &runtime);
        let credentials = Arc::new(CallosumCredentials(Arc::clone(&shared)));
        let client = ControlClient::new(
            &config,
            shared.keypair.as_ref(),
            shared.keypair.as_ref(),
            credentials,
            &host,
            &shared.shutdown,
        )
        .with_device_copy(
            shared
                .secrets()
                .ok()
                .and_then(|secrets| secrets.device_copy()),
        );
        let run = client.run(&renewal, &mut relay_requests, Some(&mut candidate_updates));
        tokio::pin!(run);
        let mut looks = tokio::time::interval(Duration::from_secs(60));
        looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = &mut run => break,
                _ = looks.tick() => shared.health.note_account_outage_time(),
            }
        }
        host.account_online().clear();
        shared.roster.removal_other_connection_status(false);
    }))
}

/// Run the task of the connection to the account service. Without it there is no
/// relay and no notice of a removal, and health would go on showing the last
/// state, "connected". So if it ends before the shutdown, end the process: the
/// daemon starts it again.
fn spawn_needed_until_shutdown(
    shutdown: CancellationToken,
    task: impl Future<Output = ()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let ended = std::panic::AssertUnwindSafe(task).catch_unwind().await;
        let cause = match &ended {
            Ok(()) if shutdown.is_cancelled() => return,
            Ok(()) => "it returned".to_owned(),
            Err(panic) => crate::blocking::panic_message(&**panic),
        };
        tracing::error!(target: "rdv-control", error = cause,
            "the task for the account service has ended although it is needed; requesting process shutdown");
        shutdown.cancel();
    })
}

struct CallosumCredentials(Arc<Shared>);

impl ControlCredentials for CallosumCredentials {
    fn credential(&self) -> Result<ControlCredential, ControlError> {
        let secrets = self.0.secrets().map_err(ControlError::LocalCredential)?;
        let credential = secrets.optional_authentication_credential();
        let fault = credential
            .is_err()
            .then(|| secrets.sign_in_fault().ok().flatten())
            .flatten();
        self.0
            .health
            .set_sign_in_again(fault == Some(crate::secret_source::SignInFault::Lost));
        if fault == Some(crate::secret_source::SignInFault::OtherKey) {
            return Err(ControlError::AccountKeyMismatch);
        }
        let Some(credential) = credential.map_err(ControlError::LocalCredential)? else {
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
    approvals: computer_added::Fetcher,
}

impl<'a> CallosumControl<'a> {
    fn new(shared: &'a Arc<Shared>, runtime: &'a RendezvousRuntime) -> Self {
        Self {
            shared,
            runtime,
            approvals: Default::default(),
        }
    }

    fn account_online(&self) -> &AccountOnline {
        &self.shared.store.management_signals.account_online
    }

    /// Whether no credential is left afterwards.
    async fn sign_out_removed_computer(
        &self,
        bearer: &str,
        replaced_by: Option<ReplacedBy>,
    ) -> bool {
        let Ok(secrets) = self.shared.secrets() else {
            return false;
        };
        let health = Arc::clone(&self.shared.health);
        let bearer = bearer.to_owned();
        crate::blocking::run_blocking("removed computer sign-out", move || {
            if secrets.sign_out_removed_computer(&bearer, replaced_by.as_ref()) {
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
}

#[async_trait::async_trait]
impl ControlHooks for CallosumControl<'_> {
    type Candidates = CandidateSet;

    fn accepts_tombstone_self(&self) -> bool {
        true
    }

    fn can_add_computers_by_code(&self) -> bool {
        true
    }

    fn adding_computers_by_code(&self, account: &str, offered: bool) {
        self.shared
            .store
            .management_signals
            .account_adds
            .connected(account, offered);
        let store = Arc::clone(&self.shared.store);
        let saved = if offered {
            account.into()
        } else {
            serde_json::Value::Null
        };
        tokio::task::spawn_blocking(move || {
            use fed_base::account_adds::SAVED_OFFER;
            let result = store.enrollment_field(SAVED_OFFER).and_then(|before| {
                if before.unwrap_or_default() == saved {
                    return Ok(());
                }
                store.set_enrollment_field(SAVED_OFFER, &saved)
            });
            if let Err(error) = result {
                tracing::warn!(target: "rdv-control", %error, "could not save whether the account adds computers by code");
            }
        });
    }

    fn begin_reconnect(&self) -> u64 {
        // A session that ends for a new sign-in reports no status, so the
        // former account's state is dropped here at the latest.
        self.account_online().clear();
        self.approvals.disconnected();
        self.runtime.begin_control_reconnect()
    }

    fn needs_account_reconnect(&self) -> bool {
        self.shared.roster.removal_other_needs_reconnect()
    }

    async fn commit_reconnect(&self, generation: u64) -> Result<(), ControlError> {
        commit_reconnect_resync(self.runtime, generation).await
    }

    fn status(&self, status: ControlStatus) {
        self.shared
            .roster
            .removal_other_connection_status(status == ControlStatus::Connected);
        if status != ControlStatus::Connected {
            self.account_online().clear();
            self.approvals.disconnected();
        } else {
            self.approvals.connected(self.shared);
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

    fn superseded(&self) {
        self.approvals.disconnected();
        self.shared.health.connection_superseded();
    }

    async fn terminal(
        &self,
        account: &str,
        reason: cortexkit_fed_client::renewal::TerminalReason,
    ) -> bool {
        self.shared.roster.removal_other_connection_status(false);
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
        self.sign_out_removed_computer(bearer, None).await
    }

    async fn device_replaced(&self, _account: &str, bearer: &str, by: &ReplacedBy) -> bool {
        self.sign_out_removed_computer(bearer, Some(by.clone()))
            .await
    }

    async fn device_copy_replaced(
        &self,
        _account: &str,
        bearer: &str,
        by: cortexkit_fed_client::device_copy::SameKeyReplacement,
    ) -> bool {
        let Ok(secrets) = self.shared.secrets() else {
            return false;
        };
        let health = Arc::clone(&self.shared.health);
        let bearer = bearer.to_owned();
        match crate::blocking::run_blocking("replaced copy sign-out", move || {
            if secrets.sign_out_replaced_copy(&bearer, by)? {
                health.set_rendezvous(RendezvousHealth::DeviceRemoved);
            }
            Ok::<_, cortexkit_store::StoreError>(matches!(
                secrets.optional_authentication_credential(),
                Ok(None)
            ))
        })
        .await
        {
            Ok(Ok(left)) => left,
            Ok(Err(error)) => {
                tracing::error!(target: "rdv-control", %error, "could not record the replaced copy");
                false
            }
            Err(error) => {
                tracing::error!(target: "rdv-control", %error, "could not sign out the replaced copy");
                false
            }
        }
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
        local: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), ControlError> {
        let roster = &self.shared.roster;
        let removal_self = update.removal_self();
        match update.into_view() {
            RegistryUpdateView::Snapshot {
                server_seq,
                rows,
                retained,
            } => {
                let generation = roster.begin_removal_other_snapshot();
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
                // The store merges repeated devices into one row, so the
                // original signed list must be checked before trusting it.
                let mut keys = HashSet::new();
                if let Some(binding) = binding.filter(|_| {
                    retained.is_empty()
                        && rows.iter().all(|row| {
                            PublicKey::from_hex(&row.x25519_pubkey_hex)
                                .is_ok_and(|key| keys.insert(key))
                        })
                }) {
                    roster.note_removal_other_snapshot(generation, binding);
                }
                self.account_online().replace(binding, &rows, unix_now_ms());
                // What waited for this list can be decided now.
                self.shared.store.management_signals.introductions_changed();
                if let Ok(secrets) = self.shared.secrets() {
                    secrets.account_contact_succeeded();
                    secrets.note_computer_link_registry(rows.iter().any(|row| {
                        PublicKey::from_hex(&row.x25519_pubkey_hex).ok() == Some(local)
                    }));
                }
            }
            RegistryUpdateView::Delta {
                server_seq,
                change,
                row,
            } => {
                if matches!(change, RegistryChange::Removed) {
                    let peer = PublicKey::from_hex(&row.x25519_pubkey_hex)
                        .map_err(|e| {
                            ControlError::Protocol(format!(
                                "registry row has invalid public key: {e}"
                            ))
                        })
                        .inspect_err(|_| roster.clear_removal_other_snapshot())?;
                    self.runtime
                        .withdraw_registry_peer(peer, binding.map(str::to_owned))
                        .await
                        .map_err(|error| {
                            ControlError::Protocol(format!(
                                "registry withdrawal task failed: {error}"
                            ))
                        })
                        .and_then(|result| {
                            result.map_err(|_| ControlError::RegistryDeltaNotDurable)
                        })
                        .inspect_err(|_| roster.clear_removal_other_snapshot())?;
                    self.account_online().remove(binding, peer, unix_now_ms());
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
                        })
                        .inspect_err(|_| roster.clear_removal_other_snapshot())?;
                    self.account_online().update(binding, &row, unix_now_ms());
                }
                if matches!(change, RegistryChange::Added | RegistryChange::Removed) {
                    // An added computer has joined, or the device that added one is gone.
                    self.shared.store.management_signals.account_adds.changed();
                }
                if matches!(change, RegistryChange::Added | RegistryChange::Removed)
                    && PublicKey::from_hex(&row.x25519_pubkey_hex).ok() == Some(local)
                {
                    if let Ok(secrets) = self.shared.secrets() {
                        secrets.note_computer_link_registry(change == RegistryChange::Added);
                    }
                }
            }
            // This leaves the shown connection state alone: an old tombstone can
            // arrive after the row of a computer that joined again. A removal
            // also comes as a change of the device list, handled above.
            RegistryUpdateView::Tombstone(record) => {
                let binding = binding.map(str::to_owned);
                if !self
                    .runtime
                    .apply_tombstone_with_origin(&record, binding, removal_self)
                    .await
                {
                    roster.clear_removal_other_snapshot();
                    return Err(ControlError::TombstoneNotDurable);
                }
            }
        }
        Ok(())
    }

    async fn removal_counts(&self, peer: PublicKey) -> bool {
        self.runtime.counts_as_removed(peer).await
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
            SignedPayload::ComputerAdded(added) => {
                let taken =
                    computer_added::on_notice(self.shared, &self.approvals, binding, added).await;
                self.shared.store.management_signals.account_adds.changed();
                return taken;
            }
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
    COMPUTER_CAPABILITIES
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
    device_update_client_builder().build()
}

pub(crate) fn device_update_client_builder() -> reqwest::ClientBuilder {
    cortexkit_fed_client::internet::http_client_builder()
        .timeout(CAPABILITIES_UPDATE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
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
    capabilities.extend(COMPUTER_CAPABILITIES.map(str::to_owned));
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
pub(crate) use tests::tombstone_ack::tombstone_self_cases;

#[cfg(test)]
mod tests {
    include!("rdv_control/rdv_control_tests.rs");
}
