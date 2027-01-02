//! Local carriage of signed fleet records. Only guards decide permission effects.

mod catch_up;
mod delivery;
mod hub;
mod inventory;
mod kept_settings;
mod keybook;
mod management;
mod membership;
mod protocol;
mod publish;
mod reading;
mod recovery_ack;
mod recovery_mode;
mod recovery_request;
mod recovery_status;
mod returned_card;
#[cfg(test)]
pub(crate) use returned_card::command_question;
mod service_reads;
mod settings;
mod shown;
mod signer_lines;
mod status;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use cortexkit_fleet_records::{Kind, Signer};
use futures_util::stream::BoxStream;
use serde_json::{json, Value};
use subc_control::{CatalogEntry, CatalogState, RouteTargetPin};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::{
    runtime::{HealthState, RendezvousRuntime},
    store::FedStore,
    subc::{ConsumerDispatchShared, LocalManagementCall},
};

pub use management::{
    handle, handle_registered, COMPUTERS_READ, DENY_SIGN, KEYBOOK_READ, KEYBOOK_WATCH,
    RECOVERY_STATUS, REPORT, RESYNC, REVOKE_SIGN, STATUS, STATUS_WATCH,
};
pub(crate) use membership::ENTORHINAL_MODULE;
pub use recovery_ack::GuardRoute;
pub use recovery_mode::RecoveryMode;
pub use recovery_request::{RECOVERY_HOLD, RECOVERY_OVERRIDE, RECOVERY_PREVIEW, RECOVERY_START};
pub use recovery_status::{
    RecoveryActivity, RecoveryReceiptStatus, RecoveryStatusCut, RecoveryStatusFacts,
    RecoveryWitnessStatus,
};
#[cfg(test)]
pub(crate) use returned_card::account_move_question;
pub use returned_card::{
    handle_shared_permissions_use, COMMAND_WARNING as SHARED_PERMISSIONS_USE_WARNING,
};
pub use service_reads::Reads;

const ROLE: &str = "fleet-guard/v1";
const RECORD_HOLD_CAPABILITY: &str = "record-hold/v1";
/// The capability of a module that tells the second keys of devices, which sign
/// without asking the person, from the first ones.
const TAP_CAPABILITY: &str = "fleet-guard-tap/v1";
/// The capability of a guard that also takes grants and revokes which name only
/// other computers, to list them. They count nowhere on this computer.
const OTHERS_CAPABILITY: &str = "fleet-guard-others/v1";
const SHOWN_CAPABILITY: &str = "fleet-guard-shown/v1";
/// Reads the key book, too, to check signed answers on its cards. It needn't be
/// a guard for that.
const APPROVALS_MODULE: &str = "cingulate";
const GRANT: &str = "fleet-grant/v1";
const REVOKE: &str = "fleet-revoke/v1";
const SETTING: &str = "fleet-setting/v1";
const DENY: &str = "fleet-deny/v1";
const LIFT: &str = "fleet-deny-lift/v1";
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Guard {
    pub module: String,
    pub pin: RouteTargetPin,
    kinds: Vec<Kind>,
    ready: bool,
    /// Whether the key book for this guard has the second keys of devices.
    takes_taps: bool,
    /// Whether it also takes grants and revokes for other computers only.
    takes_others: bool,
    takes_shown: bool,
    acknowledges_holds: bool,
    recovery_registration: Option<uuid::Uuid>,
}

impl Guard {
    fn token(&self) -> String {
        format!("{}:{}", self.pin.incarnation, self.pin.spawn)
    }

    fn debt_guard(&self) -> crate::store::DebtGuard<'_> {
        crate::store::DebtGuard {
            module: &self.module,
            incarnation: &self.pin.incarnation,
            spawn: self.pin.spawn,
        }
    }
}

pub type Guards = BTreeMap<String, Guard>;

pub(crate) fn keep_continuous_recovery_registrations(previous: &Guards, next: &mut Guards) {
    for (id, guard) in next
        .iter_mut()
        .filter(|(_, guard)| guard.acknowledges_holds)
    {
        // Assign continuity at publication so even a loss hidden by watch
        // coalescing cannot bring an old acknowledgment back into force.
        guard.recovery_registration = previous
            .get(id)
            .filter(|old| old.pin == guard.pin)
            .and_then(|old| old.recovery_registration)
            .or_else(|| Some(uuid::Uuid::new_v4()));
    }
}

fn is_live_entry(entry: &CatalogEntry) -> bool {
    entry.nonce_verified && matches!(entry.state, None | Some(CatalogState::Running))
}

fn provides(entry: &CatalogEntry, capability: &str) -> bool {
    entry
        .capabilities
        .as_ref()
        .is_some_and(|caps| caps.provides.iter().any(|name| name == capability))
}

pub(crate) fn recovery_guard_observations(
    entries: &[CatalogEntry],
) -> BTreeMap<String, Option<bool>> {
    entries
        .iter()
        .filter(|entry| {
            is_live_entry(entry)
                && entry.incarnation.is_some()
                && entry.spawn.is_some()
                && fed_core::profile::valid_identifier(&entry.module_id)
        })
        .map(|entry| {
            let capability = entry
                .role_declarations
                .contains_key(ROLE)
                .then(|| provides(entry, RECORD_HOLD_CAPABILITY));
            (entry.module_id.clone(), capability)
        })
        .collect()
}

pub(crate) fn approvals_takes_taps(entries: &[CatalogEntry]) -> bool {
    entries.iter().any(|entry| {
        entry.module_id == APPROVALS_MODULE
            && is_live_entry(entry)
            && provides(entry, TAP_CAPABILITY)
    })
}

pub(crate) fn approvals_takes_own_apps(entries: &[CatalogEntry]) -> bool {
    entries.iter().any(|entry| {
        entry.module_id == APPROVALS_MODULE
            && is_live_entry(entry)
            && provides(entry, "own-app-keys/v1")
    })
}

pub(crate) fn guard_registry(entries: &[CatalogEntry]) -> Guards {
    entries
        .iter()
        .filter_map(|entry| {
            if !is_live_entry(entry) || !fed_core::profile::valid_identifier(&entry.module_id) {
                return None;
            }
            let declaration = entry.role_declarations.get(ROLE)?;
            let names = declaration
                .get("kinds")?
                .as_array()?
                .iter()
                .map(Value::as_str)
                .collect::<Option<Vec<_>>>()?;
            let kinds = names
                .into_iter()
                .filter_map(|kind| match kind {
                    GRANT => Some(Kind::Grant),
                    REVOKE => Some(Kind::Revoke),
                    SETTING => Some(Kind::Setting),
                    DENY => Some(Kind::Deny),
                    LIFT => Some(Kind::DenyLift),
                    _ => None,
                })
                .collect();
            let module = entry.module_id.clone();
            Some((
                module.clone(),
                Guard {
                    module,
                    kinds,
                    ready: entry.ready,
                    takes_taps: provides(entry, TAP_CAPABILITY),
                    takes_others: provides(entry, OTHERS_CAPABILITY),
                    takes_shown: provides(entry, SHOWN_CAPABILITY),
                    acknowledges_holds: provides(entry, RECORD_HOLD_CAPABILITY),
                    recovery_registration: None,
                    pin: RouteTargetPin {
                        incarnation: entry.incarnation.clone()?,
                        spawn: entry.spawn?,
                    },
                },
            ))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bucket {
    Records,
    Results,
}

#[derive(Clone, Debug)]
pub struct BucketEntry {
    pub key: String,
    pub revision: u64,
    /// A delete marker has no bytes. It is not a permission revocation.
    pub bytes: Option<Vec<u8>>,
}

pub struct BucketCut {
    pub through: u64,
    pub entries: Vec<BucketEntry>,
    pub changes: BoxStream<'static, Result<BucketEntry, String>>,
}

/// One connection to one hub. After a change of either, the next one is another link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubLink {
    /// Never used again by this process.
    pub number: u64,
    /// The hub that the connection's credential names, by the SHA-256 of its certificate key.
    /// `None` if the credential doesn't say.
    pub hub: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BucketWriteError {
    Unavailable(String),
    Race,
    DifferentBytes,
}

impl std::fmt::Display for BucketWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(reason) => write!(f, "hub unavailable: {reason}"),
            Self::Race => f.write_str("the slot revision changed"),
            Self::DifferentBytes => f.write_str("the key already holds different bytes"),
        }
    }
}

#[async_trait::async_trait]
pub trait FleetBucket: Send + Sync {
    async fn get(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
    ) -> Result<Option<BucketEntry>, String>;
    async fn create_or_same(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<(), BucketWriteError>;
    async fn create(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<(), BucketWriteError>;
    async fn update(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
        expected_revision: u64,
    ) -> Result<(), BucketWriteError>;
    /// Write one of this computer's own keys in the result bucket, over exactly
    /// this link: create it if `expected` is `None`, else replace the value of
    /// that revision. Without a `value` the key is deleted.
    async fn put_own_result_key(
        &self,
        fleet: &str,
        link: &HubLink,
        key: &str,
        expected: Option<u64>,
        value: Option<Vec<u8>>,
    ) -> Result<(), BucketWriteError>;
    /// The link that requests for this fleet go over now.
    fn link(&self, fleet: &str) -> Option<HubLink>;
    /// The initial entries and stream start at the same cut, without a gap.
    async fn watch(&self, fleet: &str, bucket: Bucket, prefix: &str) -> Result<BucketCut, String>;
}

pub struct FleetSignature {
    pub signer: Signer,
    pub signature: Vec<u8>,
}

#[derive(Debug)]
pub enum SignError {
    Transient(String),
    Refused(String),
}

#[async_trait::async_trait]
pub trait FleetSigner: Send + Sync {
    async fn sign(&self, canonical_record: &[u8]) -> Result<FleetSignature, SignError>;
}

#[derive(Debug)]
pub enum GuardError {
    /// The guard answered without a result.
    Refused(String),
    /// The guard hung, restarted or could not be reached.
    Unanswered(String),
}

impl std::fmt::Display for GuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Refused(reason) | Self::Unanswered(reason)) = self;
        f.write_str(reason)
    }
}

#[async_trait::async_trait]
pub trait GuardCaller: Send + Sync {
    async fn call(&self, guard: &Guard, method: &str, params: Value) -> Result<Value, GuardError>;
}

/// Which paired computers have a session with this one now.
pub trait Connections: Send + Sync {
    fn is_connected(&self, computer: fed_core::identity::PublicKey) -> bool;
}

impl Connections for RendezvousRuntime {
    fn is_connected(&self, computer: fed_core::identity::PublicKey) -> bool {
        self.peer_connection(computer).connected
    }
}

#[async_trait::async_trait]
pub trait FleetIdentity: Send + Sync {
    async fn current(&self) -> Result<CurrentFleet, String>;
}

pub struct CurrentFleet {
    pub id: Option<String>,
    pub confirmed_account_id: Option<String>,
}

#[async_trait::async_trait]
impl FleetIdentity for ConsumerDispatchShared {
    async fn current(&self) -> Result<CurrentFleet, String> {
        let bytes = self
            .call_management(
                crate::subc::VAULT_MODULE_ID,
                json!({"method":"fleet.list","params":{}})
                    .to_string()
                    .into_bytes(),
                CALL_TIMEOUT,
            )
            .await
            .map_err(|_| "could not reach the vault to read the current fleet")?;
        parse_current_fleet(&bytes)
    }
}

fn parse_current_fleet(bytes: &[u8]) -> Result<CurrentFleet, String> {
    let reply: Value =
        serde_json::from_slice(bytes).map_err(|_| "fleet.list did not return valid JSON")?;
    let result = &reply["result"];
    let Some(fleets) = result["fleets"].as_array().filter(|_| {
        result
            .as_object()
            .is_some_and(|fields| fields.contains_key("current") && !fields.contains_key("error"))
    }) else {
        return Err("fleet.list did not return a fleet snapshot".into());
    };
    let id = match &result["current"] {
        Value::Null => None,
        Value::String(id) if !id.is_empty() => Some(id.clone()),
        _ => return Err("fleet.list returned an invalid current fleet".into()),
    };
    let row = id
        .as_deref()
        .and_then(|id| fleets.iter().find(|row| row["fleet"].as_str() == Some(id)));
    let confirmed_account_id = match row.and_then(|row| row.get("confirmed_account_id")) {
        None | Some(Value::Null) => None,
        Some(Value::String(account)) if !account.trim().is_empty() => Some(account.clone()),
        Some(_) => return Err("fleet.list returned an invalid account confirmation".into()),
    };
    Ok(CurrentFleet {
        id,
        confirmed_account_id,
    })
}

#[async_trait::async_trait]
impl GuardCaller for ConsumerDispatchShared {
    async fn call(&self, guard: &Guard, method: &str, params: Value) -> Result<Value, GuardError> {
        use subc_client_rs::CallError;

        let body = json!({"method":method,"params":params})
            .to_string()
            .into_bytes();
        let response = self
            .call_fleet_guard(&guard.module, guard.pin.clone(), body, CALL_TIMEOUT)
            .await
            .map_err(|error| match error {
                CallError::Module(_) => GuardError::Refused(error.to_string()),
                _ => GuardError::Unanswered(error.to_string()),
            })?;
        guard_result(&response)
    }
}

/// The `result` of a guard's reply. A reply without one is a refusal, for example
/// because the guard first wants all records again.
fn guard_result(reply: &[u8]) -> Result<Value, GuardError> {
    let reply: Value =
        serde_json::from_slice(reply).map_err(|error| GuardError::Refused(error.to_string()))?;
    let result = &reply["result"];
    if result.is_object() && result.get("error").is_none() {
        return Ok(result.clone());
    }
    let code = [&reply["error"]["code"], &result["error"]["code"]]
        .into_iter()
        .find_map(Value::as_str)
        .filter(|code| {
            code.len() <= 64 && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        });
    Err(GuardError::Refused(match code {
        Some(code) => format!("fleet guard refused: {code}"),
        None => "fleet guard did not return a result".into(),
    }))
}

#[derive(Clone, Debug)]
struct FleetLease {
    id: String,
    generation: u64,
    cancelled: CancellationToken,
}

#[derive(Default)]
struct Fence {
    /// Counts the fleets so far.
    generation: u64,
    /// Counts changes to the vault answer, even when no lease can be opened.
    book_generation: u64,
    /// The vault's last answer: the fleet that this computer is in, or
    /// `Some(None)` for none. `None` until the vault has answered. The lease
    /// can't say this: it also is absent before the first answer and while the
    /// store still holds the rows of another fleet.
    answer: Option<Option<String>>,
}

#[derive(Clone)]
struct GuardResync {
    token: String,
    request: Option<String>,
    /// Two requests with the same name still start separate rounds of shown copies.
    serial: u64,
    wait: Option<ResyncWait>,
}

#[derive(Clone, Copy)]
struct ResyncWait {
    since: tokio::time::Instant,
    reported: bool,
}

pub struct FleetCarrier {
    store: Arc<FedStore>,
    machine: String,
    report_time: fn() -> u64,
    runtime: Option<Arc<RendezvousRuntime>>,
    connections: Arc<dyn Connections>,
    guards: watch::Receiver<Guards>,
    part_catalog: watch::Receiver<crate::runtime::CatalogWatchValue>,
    approvals_takes_taps: watch::Receiver<bool>,
    approvals_takes_own_apps: watch::Receiver<bool>,
    /// What the CortexKit service here said last that it can read. `None` until it has.
    service_reads: watch::Receiver<Option<Reads>>,
    caller: Arc<dyn GuardCaller>,
    settings_daemon: Option<Arc<dyn settings::SettingsDaemon>>,
    identity: Arc<dyn FleetIdentity>,
    membership: membership::Membership,
    bucket: Option<Arc<dyn FleetBucket>>,
    hub: Option<Arc<hub::FleetHub>>,
    signer: Option<Arc<dyn FleetSigner>>,
    identity_read: tokio::sync::Mutex<()>,
    /// Asks for an early fleet read: one failed, or the pairings, the main
    /// computer or its member list changed, which can mean another fleet.
    identity_wanted: tokio::sync::Notify,
    /// The fleet this computer is in, for readers. Only [`Self::set_fleet`]
    /// changes it, with `fence` held.
    current: watch::Sender<Option<FleetLease>>,
    /// Orders fleet changes against store writes made for a fleet, and against
    /// reads that name the fleet. It is held across those writes, so only
    /// blocking threads take it.
    fence: Mutex<Fence>,
    keybook: Mutex<keybook::ComputerHistory>,
    results: Mutex<status::Results>,
    /// The record each guard is being handed right now, by module.
    delivering: Mutex<BTreeMap<String, delivery::InFlight>>,
    /// The keys of grants, revokes, denies and lifts the hub holds, known only
    /// while a watch is live.
    hub_keys: Mutex<Option<delivery::HeldKeys>>,
    /// What the person's computers say to each other in the result bucket, known only
    /// while a watch is live.
    lines: Mutex<Option<catch_up::Lines>>,
    returned_card: returned_card::ReturnedCard,
    /// The computers whose line about their service is broken now.
    broken_reads: Mutex<std::collections::BTreeSet<String>>,
    /// The newest name that each guard gave to a question for all its records,
    /// with the process that asked.
    resyncs: Mutex<BTreeMap<String, GuardResync>>,
    resync_changed: tokio::sync::Notify,
    recovery_mode: RecoveryMode,
    recovery_books: Mutex<recovery_ack::Books>,
    recovery_run: uuid::Uuid,
    recovery_status: Mutex<recovery_status::Snapshots>,
    /// Asks for a check of this computer's own lines.
    lines_wanted: tokio::sync::Notify,
    /// Asks for a check that the hub still holds every guard's records.
    republish: tokio::sync::Notify,
    settings_republish: tokio::sync::Notify,
    /// Counts changes a status can show.
    changed: watch::Sender<u64>,
    /// Counts changes that can give a guard something to receive, apart from
    /// changes of the records themselves.
    records_wanted: watch::Sender<u64>,
    /// Counts publications added to the outbox, and the revokes and denies
    /// among them.
    queued: watch::Sender<u64>,
    queued_records: watch::Sender<u64>,
    cut_requested: watch::Sender<u64>,
    dropped: std::sync::atomic::AtomicU64,
    health: Arc<HealthState>,
    reading: Mutex<reading::Reading>,
    /// Kinds of records that this version doesn't know, as far as the log has named them.
    unknown_kinds: Mutex<std::collections::BTreeSet<String>>,
    /// How many records for other computers waited for their signer's key at the last pass.
    unknown_signers: std::sync::atomic::AtomicUsize,
    outbox_unread: reading::HourlyWarning,
    /// Passes over the records, and signature checks made in them.
    #[cfg(test)]
    sweeps: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    checks: std::sync::atomic::AtomicUsize,
    /// While this is set, no kept removal is put back.
    #[cfg(test)]
    removals_held_back: watch::Sender<bool>,
}

impl FleetCarrier {
    #[allow(clippy::too_many_arguments)]
    pub fn connected(
        store: Arc<FedStore>,
        machine: String,
        runtime: Arc<RendezvousRuntime>,
        guards: watch::Receiver<Guards>,
        part_catalog: watch::Receiver<crate::runtime::CatalogWatchValue>,
        approvals_takes_taps: watch::Receiver<bool>,
        approvals_takes_own_apps: watch::Receiver<bool>,
        service_reads: watch::Receiver<Option<Reads>>,
        dispatch: Arc<ConsumerDispatchShared>,
        entorhinal_catalog: crate::subc::CatalogRegistration,
        daemon: subc_client_rs::ModuleHandle,
        approvals: Arc<dyn crate::config_consent::ModuleService>,
        recovery_mode: RecoveryMode,
    ) -> Arc<Self> {
        let hub = dispatch
            .bus_consumer()
            .map(hub::FleetHub::new)
            .map(Arc::new);
        Arc::new(Self {
            store,
            machine,
            report_time: fed_core::time::now_ms,
            connections: runtime.clone(),
            health: runtime.health().clone(),
            runtime: Some(runtime),
            guards,
            part_catalog,
            approvals_takes_taps,
            approvals_takes_own_apps,
            service_reads,
            caller: dispatch.clone(),
            settings_daemon: Some(Arc::new(daemon)),
            identity: dispatch.clone(),
            signer: Some(dispatch.clone()),
            membership: membership::Membership::new(dispatch, entorhinal_catalog),
            bucket: hub.clone().map(|hub| hub as Arc<dyn FleetBucket>),
            hub,
            identity_read: tokio::sync::Mutex::new(()),
            identity_wanted: tokio::sync::Notify::new(),
            current: watch::Sender::new(None),
            fence: Mutex::default(),
            keybook: Mutex::default(),
            results: Mutex::default(),
            delivering: Mutex::default(),
            hub_keys: Mutex::default(),
            lines: Mutex::default(),
            returned_card: returned_card::ReturnedCard::new(approvals),
            broken_reads: Mutex::default(),
            resyncs: Mutex::default(),
            resync_changed: tokio::sync::Notify::new(),
            recovery_mode,
            recovery_books: Mutex::default(),
            recovery_run: uuid::Uuid::new_v4(),
            recovery_status: Mutex::default(),
            lines_wanted: tokio::sync::Notify::new(),
            republish: tokio::sync::Notify::new(),
            settings_republish: tokio::sync::Notify::new(),
            changed: watch::Sender::new(0),
            records_wanted: watch::Sender::new(0),
            queued: watch::Sender::new(0),
            queued_records: watch::Sender::new(0),
            cut_requested: watch::Sender::new(0),
            dropped: std::sync::atomic::AtomicU64::new(0),
            reading: Mutex::default(),
            unknown_kinds: Mutex::default(),
            unknown_signers: Default::default(),
            outbox_unread: reading::HourlyWarning::default(),
            #[cfg(test)]
            sweeps: 0.into(),
            #[cfg(test)]
            checks: 0.into(),
            #[cfg(test)]
            removals_held_back: watch::Sender::new(false),
        })
    }

    pub fn dropped_containers(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn daemon_reconnected(&self) {
        self.recut();
        self.signal();
    }

    fn active(&self) -> Option<FleetLease> {
        self.current.borrow().clone()
    }

    fn is_current(&self, lease: &FleetLease) -> bool {
        self.current
            .borrow()
            .as_ref()
            .is_some_and(|active| active.generation == lease.generation)
    }

    /// Run `write` if `lease` is still the current fleet, and keep the fleet
    /// from changing until it returns. It can wait for a store write, so call
    /// it from a blocking thread only.
    fn while_current<T>(&self, lease: &FleetLease, write: impl FnOnce() -> T) -> Option<T> {
        let _fence = self.fence.lock().unwrap_or_else(|p| p.into_inner());
        self.is_current(lease).then(write)
    }

    fn signal(&self) {
        self.changed.send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    fn want_records(&self) {
        self.records_wanted
            .send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    fn queued_publication(&self) {
        self.queued.send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    /// A revoke or deny was added to the outbox.
    fn queued_record(&self) {
        self.queued_records
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        self.queued_publication();
    }

    /// Remember how `guard` named its question for all its records, or that the
    /// newest one had no name.
    fn name_resync(&self, guard: &Guard, name: Option<String>) {
        let mut resyncs = self.resyncs.lock().unwrap_or_else(|p| p.into_inner());
        if name.is_none() && !guard.takes_shown {
            resyncs.remove(&guard.module);
            self.resync_changed.notify_one();
            return;
        }
        let token = guard.token();
        let old = resyncs.get(&guard.module);
        let serial = old.map_or(1, |old| old.serial.wrapping_add(1));
        let wait = name.as_ref().map(|_| {
            // Asking again for records must not hide how long the guard has waited.
            old.filter(|old| old.token == token)
                .and_then(|old| old.wait)
                .unwrap_or_else(|| ResyncWait {
                    since: tokio::time::Instant::now(),
                    reported: false,
                })
        });
        resyncs.insert(
            guard.module.clone(),
            GuardResync {
                token,
                request: name,
                serial,
                wait,
            },
        );
        self.resync_changed.notify_one();
    }

    fn recut(&self) {
        self.cut_requested
            .send_modify(|rev| *rev = rev.wrapping_add(1));
    }
}

#[cfg(test)]
#[path = "fleet_carrier/tests.rs"]
mod tests;
