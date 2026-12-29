//! Local-subc plumbing: the catalog client and the consumer-backed dispatch.
//!
//! Two independent connections to the local daemon live here:
//! - [`CatalogClient`]: a dedicated authenticated control connection used for
//!   `catalog.list` (the origin of every exposed-surface snapshot, fed-wire
//!   §7.1). Kept separate from the module registration connection so control
//!   polling never competes with data-plane frames.
//! - [`ConsumerDispatch`]: the production [`LocalDispatch`] — forwards an
//!   admitted, canonicalized call onto the local tool provider through
//!   `SubcConsumer` with the profile-authored BindIdentity (§8.4).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    hash::Hash,
    path::Path,
    sync::Arc,
    time::Duration,
};

use fed_core::catalog::{
    LocalModule, LocalTool, ManagementOp, ManagementSurface, WireConcurrency, WireExecutionMode,
    WireOpKind,
};
use subc_client_rs::{
    CallError, CallOptions, CloseRouteOptions, ConsumerOptions, RouteHandle, SubcConsumer,
};
use subc_control::{
    CatalogEntry, CatalogState, ClientControlRequest, ClientControlResponse, NotReadyReason,
    RouteTargetPin, ROUTE_OPEN_EXPECT_TARGET_CAPABILITY,
};
use subc_protocol::{
    manifest::{Concurrency, ExecutionMode, ManagementOperationKind, OperationGroup, ProviderRole},
    BindIdentity, Flags, Frame, FrameType, Priority, RouteTarget,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{net::TcpStream, sync::Mutex, time::timeout};

use crate::forwarder::{
    CallSurfaceKind, DispatchOutcome, HostRefusalCode, HostRefusalHint, HostRefusalReason,
    LocalDispatch, RelayTarget,
};

pub(crate) mod vault_diagnostics;
use vault_diagnostics::{vault_error_code, vault_refusal_category, VaultCallLog, VaultOperation};

const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const SLOW_PEER_DISPATCH_THRESHOLD: Duration = Duration::from_secs(1);
pub const ADMISSION_FACTS_RELAY_CAPABILITY: &str = "admission_facts_relay_v1";

#[derive(Clone, Copy)]
pub(crate) enum PeerDispatchStage {
    Scope,
    Rebind,
    Window,
    BindRoute,
    Rebind2,
    Call,
    Lookup,
    ClaimPlacement,
    Admission,
    Permit,
    FinalStart,
    RelayRouteLock,
    RelayAudit,
    RelayReply,
    PreForwarder,
    ModuleRestart,
}

/// Keep route preparation separate from the SDK wait, which includes a lazy
/// route.open on the first use. Repeated route checks accumulate in their stage.
#[derive(Clone)]
pub(crate) struct PeerDispatchTimings {
    started: tokio::time::Instant,
    elapsed: [Duration; 16],
}

impl PeerDispatchTimings {
    pub(crate) fn new() -> Self {
        Self::from_started(tokio::time::Instant::now())
    }

    pub(crate) fn from_started(started: tokio::time::Instant) -> Self {
        let mut timings = Self {
            started,
            elapsed: [Duration::ZERO; 16],
        };
        // Receipt precedes the session's confirmation/watermark work. Preserve
        // that gap as well as the awaits measured by the forwarder itself.
        timings.elapsed[PeerDispatchStage::PreForwarder as usize] = started.elapsed();
        timings
    }

    pub(crate) fn measure_sync<T>(
        &mut self,
        stage: PeerDispatchStage,
        operation: impl FnOnce() -> T,
    ) -> T {
        let started = tokio::time::Instant::now();
        let outcome = operation();
        self.elapsed[stage as usize] += started.elapsed();
        outcome
    }

    pub(crate) async fn measure<T>(
        &mut self,
        stage: PeerDispatchStage,
        future: impl std::future::Future<Output = T>,
    ) -> T {
        let started = tokio::time::Instant::now();
        let outcome = future.await;
        self.elapsed[stage as usize] += started.elapsed();
        outcome
    }

    pub(crate) fn log(
        &self,
        operation: &str,
        module: &str,
        op: &str,
        surface: CallSurfaceKind,
        peer: Option<fed_core::identity::PublicKey>,
    ) {
        let total = self.started.elapsed();
        if total < SLOW_PEER_DISPATCH_THRESHOLD {
            return;
        }
        // Production peer dispatchers have the key; disconnected test consumers
        // may not. Derive the fingerprint only when a slow operation is logged.
        let fingerprint = peer.map(|peer| peer.fingerprint());
        let surface = match surface {
            CallSurfaceKind::Tool => "tool",
            CallSurfaceKind::Management => "management",
        };
        let [scope_ms, rebind_ms, window_ms, bind_route_ms, rebind2_ms, call_ms, lookup_ms, claim_placement_ms, admission_ms, permit_ms, final_start_ms, relay_route_lock_ms, relay_audit_ms, relay_reply_ms, pre_forwarder_ms, module_restart_ms] =
            self.elapsed.map(|d| d.as_millis());
        tracing::info!(target: "subc", activity = operation, module_name = %module, operation = %op,
            surface, peer_id = fingerprint.as_deref().unwrap_or("unknown"),
            total_ms = total.as_millis(), pre_forwarder_ms, lookup_ms, claim_placement_ms,
            admission_ms, permit_ms, final_start_ms, module_restart_ms, relay_route_lock_ms,
            relay_audit_ms, relay_reply_ms, scope_ms, rebind_ms, window_ms, bind_route_ms,
            rebind2_ms, call_ms,
            "slow request from a peer");
    }
}

/// Dedicated control connection for `catalog.list`.
///
/// Reconnects lazily: a failed RPC drops the cached stream and the next call
/// re-dials from the connection file (the daemon may have restarted — its
/// port and key can change, so re-reading the file is the reconnect).
pub struct CatalogClient {
    connection_file_path: std::path::PathBuf,
    stream: Mutex<Option<TcpStream>>,
    next_corr: std::sync::atomic::AtomicU64,
    pub(crate) federated_providers:
        Arc<std::sync::RwLock<HashMap<String, FederatedProviderRegistration>>>,
    call_origin_daemon: std::sync::atomic::AtomicBool,
    probe_scope_capabilities: std::sync::atomic::AtomicBool,
    daemon_version: std::sync::RwLock<Option<String>>,
    phone_declarations: Mutex<PhoneDeclarationCache>,
    phone_declarations_incomplete: std::sync::atomic::AtomicBool,
    fleet_guards: tokio::sync::watch::Sender<crate::fleet_carrier::Guards>,
    approvals_takes_taps: tokio::sync::watch::Sender<bool>,
    entorhinal_registration: tokio::sync::watch::Sender<Option<serde_json::Value>>,
    agent_coordination: tokio::sync::watch::Sender<Option<serde_json::Value>>,
    #[cfg(test)]
    scripted: Option<ScriptedCatalog>,
}

#[cfg(test)]
pub(crate) enum ScriptedCatalogResult {
    Catalog(LocalCatalog),
    Blocked(LocalCatalog, Arc<tokio::sync::Semaphore>),
    Transient(String),
    Incompatible(String),
}

#[cfg(test)]
struct ScriptedCatalog {
    results: std::sync::Mutex<std::collections::VecDeque<ScriptedCatalogResult>>,
    poll_count: std::sync::atomic::AtomicUsize,
    /// The number of reads served so far, for a test waiting on the next one.
    polls: tokio::sync::watch::Sender<usize>,
    watch_generation: std::sync::atomic::AtomicU64,
    watch_updates: std::sync::atomic::AtomicUsize,
}

/// One `catalog.list` result: the daemon's own generation counter plus the
/// local daemon's federatable surfaces mapped into fed-core's wire vocabulary.
#[derive(Debug, Clone)]
pub struct LocalCatalog {
    pub generation: u64,
    /// Assigned by the hub, independently of the daemon registry generation.
    pub outbound_projection_revision: Option<u64>,
    pub modules: Vec<LocalModule>,
    /// Sharing declarations from the live entries, without restart carryover.
    pub sharing: crate::sharing::Declarations,
    /// Live effective declarations paired with the registration they authorize.
    pub phone_declarations: Arc<BTreeMap<String, ModulePhoneDeclaration>>,
    /// Catalog metadata used by local device access, not by the peer wire catalog.
    pub(crate) operation_metadata: BTreeMap<String, CatalogOperationMetadata>,
    /// Only for presentation and for explaining a refusal, never for a route bind.
    pub(crate) drain_offers: Option<CatalogDrainOffers>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogDrainOffers {
    pub(crate) sharing: crate::sharing::Declarations,
    pub(crate) phone_declarations: Arc<BTreeMap<String, ModulePhoneDeclaration>>,
    pub(crate) modules: Arc<BTreeSet<String>>,
}

impl LocalCatalog {
    pub(crate) fn offered_phone_declarations(
        &self,
    ) -> &Arc<BTreeMap<String, ModulePhoneDeclaration>> {
        self.drain_offers
            .as_ref()
            .map_or(&self.phone_declarations, |offers| {
                &offers.phone_declarations
            })
    }

    /// Registration from the daemon entry that supplied the module's operation
    /// kinds, even when that entry published no phone declarations.
    pub(crate) fn target_pin(&self, module: &str) -> Option<RouteTargetPin> {
        let registration = self.phone_declarations.get(module)?;
        Some(RouteTargetPin {
            incarnation: registration.incarnation.clone()?,
            spawn: registration.spawn?,
        })
    }

    /// Whether the daemon lists the module as starting or restarting. A module
    /// the daemon doesn't supervise has no pin either, but it is running.
    pub(crate) fn is_restarting(&self, module: &str) -> bool {
        self.drain_offers
            .as_ref()
            .is_some_and(|offers| offers.modules.contains(module))
    }

    #[cfg(test)]
    pub(crate) fn with_test_registrations(mut self) -> Self {
        let declarations = Arc::make_mut(&mut self.phone_declarations);
        for module in &self.modules {
            declarations
                .entry(module.module_id.clone())
                .or_insert_with(|| ModulePhoneDeclaration {
                    operations: Default::default(),
                    module_name: module.module_id.clone(),
                    management_descriptions: Default::default(),
                    incarnation: Some("scripted-daemon".into()),
                    spawn: Some(self.generation),
                    effective_digest: None,
                    unread: false,
                });
        }
        self
    }

    /// The catalog as it is while `module` restarts: listed, but without a
    /// process to pin to.
    #[cfg(test)]
    pub(crate) fn with_restarting(mut self, module: &str) -> Self {
        let entry = Arc::make_mut(&mut self.phone_declarations)
            .get_mut(module)
            .unwrap();
        (entry.incarnation, entry.spawn) = (None, None);
        self.drain_offers = Some(CatalogDrainOffers {
            sharing: self.sharing.clone(),
            phone_declarations: Arc::clone(&self.phone_declarations),
            modules: Arc::new([module.to_owned()].into()),
        });
        self
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CatalogOperationMetadata {
    pub titles: BTreeMap<String, String>,
    pub groups: BTreeMap<String, OperationGroup>,
    pub requires: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PhoneAudience {
    Phone,
    Simulator,
    App,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PhoneOperationSurface {
    Management,
    Tool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhoneOperation {
    pub audiences: BTreeSet<PhoneAudience>,
    pub title: Option<String>,
    pub description: Option<String>,
}

pub type PhoneOperations = BTreeMap<(PhoneOperationSurface, String), PhoneOperation>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModulePhoneDeclaration {
    pub operations: PhoneOperations,
    pub module_name: String,
    pub(crate) management_descriptions: BTreeMap<String, String>,
    pub incarnation: Option<String>,
    pub spawn: Option<u64>,
    pub effective_digest: Option<String>,
    pub(crate) unread: bool,
}

impl ModulePhoneDeclaration {
    fn for_entry(entry: &CatalogEntry, operations: PhoneOperations) -> Self {
        Self {
            operations,
            module_name: entry
                .display_name
                .clone()
                .unwrap_or_else(|| entry.module_id.clone()),
            management_descriptions: entry
                .roles
                .iter()
                .filter_map(|role| match role {
                    ProviderRole::ManagementSurface { operations, .. } => Some(operations),
                    _ => None,
                })
                .flatten()
                .filter_map(|operation| {
                    operation
                        .description
                        .as_ref()
                        .map(|description| (operation.name.clone(), description.clone()))
                })
                .collect(),
            incarnation: entry.incarnation.clone(),
            spawn: entry.spawn,
            effective_digest: entry.effective_declarations_digest.clone(),
            unread: false,
        }
    }
}

#[derive(Clone, Default)]
struct PhoneDeclarationCache {
    provider: String,
    generation: Option<u64>,
    modules: BTreeMap<String, CachedPhoneDeclaration>,
    running_offers: BTreeMap<String, RunningCatalogOffer>,
    #[cfg(test)]
    validations: usize,
}

#[derive(Clone)]
struct RunningCatalogOffer {
    entry: CatalogEntry,
    phone: ModulePhoneDeclaration,
}

impl PhoneDeclarationCache {
    fn project_offers(
        &mut self,
        modules: &[CatalogEntry],
        live_phone: &BTreeMap<String, ModulePhoneDeclaration>,
    ) -> Option<CatalogDrainOffers> {
        let mut unique = BTreeMap::new();
        for entry in modules {
            unique
                .entry(entry.module_id.as_str())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(entry));
        }
        self.running_offers.retain(|id, _| {
            unique
                .get(id.as_str())
                .copied()
                .flatten()
                .is_some_and(is_catalog_drain)
        });
        for (id, entry) in unique {
            if let Some((entry, phone)) = entry
                .filter(|entry| matches!(entry.state, None | Some(CatalogState::Running)))
                .zip(live_phone.get(id))
            {
                self.running_offers.insert(
                    id.to_owned(),
                    RunningCatalogOffer {
                        entry: entry.clone(),
                        phone: phone.clone(),
                    },
                );
            }
        }
        let draining: BTreeSet<_> = modules
            .iter()
            .filter(|entry| is_catalog_drain(entry))
            .map(|entry| entry.module_id.clone())
            .collect();
        if draining.is_empty() {
            return None;
        }
        // The daemon carries manifest surfaces through a drain, but omits
        // registration identity, trust flags, and digests. Restore them only
        // in the presentation view.
        let mut phone = live_phone.clone();
        let offer_entries: Vec<_> = modules
            .iter()
            .map(|entry| {
                if !is_catalog_drain(entry) {
                    return entry.clone();
                }
                let running = self.running_offers.get(&entry.module_id);
                let offer = with_offer_marks(entry.clone(), running.map(|last| &last.entry));
                if let Some(declaration) = phone.get_mut(&entry.module_id) {
                    *declaration = running.map_or_else(
                        || ModulePhoneDeclaration::for_entry(&offer, PhoneOperations::new()),
                        |last| last.phone.clone(),
                    );
                }
                offer
            })
            .collect();
        Some(CatalogDrainOffers {
            sharing: crate::sharing::Declarations::from_catalog(&offer_entries),
            phone_declarations: Arc::new(phone),
            modules: Arc::new(draining),
        })
    }
}

fn is_catalog_drain(entry: &CatalogEntry) -> bool {
    matches!(
        entry.state,
        Some(CatalogState::Starting | CatalogState::Restarting)
    )
}

fn with_offer_marks(mut entry: CatalogEntry, running: Option<&CatalogEntry>) -> CatalogEntry {
    entry.nonce_verified = running.is_some_and(|entry| entry.nonce_verified);
    entry.first_party = running.and_then(|entry| entry.first_party);
    entry.origin = running.and_then(|entry| entry.origin);
    entry.incarnation = running.and_then(|entry| entry.incarnation.clone());
    entry.spawn = running.and_then(|entry| entry.spawn);
    entry.requested_declarations_digest =
        running.and_then(|entry| entry.requested_declarations_digest.clone());
    entry.approved_declarations_digest =
        running.and_then(|entry| entry.approved_declarations_digest.clone());
    entry.effective_declarations_digest =
        running.and_then(|entry| entry.effective_declarations_digest.clone());
    entry.role_declarations =
        running.map_or_else(Default::default, |entry| entry.role_declarations.clone());
    entry
}

#[derive(Clone)]
struct CachedPhoneDeclaration {
    raw: Option<serde_json::Map<String, serde_json::Value>>,
    parsed: ModulePhoneDeclaration,
    surfaces: BTreeSet<(PhoneOperationSurface, String)>,
    warning: Option<&'static str>,
}

fn phone_surface_names(entry: &CatalogEntry) -> BTreeSet<(PhoneOperationSurface, String)> {
    let mut surfaces = BTreeSet::new();
    for role in &entry.roles {
        match role {
            ProviderRole::ToolProvider { tools, .. } => surfaces.extend(
                tools
                    .iter()
                    .map(|tool| (PhoneOperationSurface::Tool, tool.name.clone())),
            ),
            ProviderRole::ManagementSurface { operations, .. } => surfaces.extend(
                operations
                    .iter()
                    .map(|op| (PhoneOperationSurface::Management, op.name.clone())),
            ),
            _ => {}
        }
    }
    surfaces
}

fn add_reviewed_phone_operations(entry: &CatalogEntry, declarations: &mut PhoneOperations) {
    use subc_protocol::manifest::OperationDelivery;

    // These modules run third-party programs, so the daemon wouldn't take their
    // own declarations. Only a spawn verified by the daemon may use this list.
    if !entry.nonce_verified {
        return;
    }
    const QUERY: ManagementOperationKind = ManagementOperationKind::Query;
    const MUTATE: ManagementOperationKind = ManagementOperationKind::Mutate;
    let reviewed = match entry.module_id.as_str() {
        "mcp-stdio-adapter" => [
            ("connectors.list", "unary", QUERY),
            ("connectors.watch", "watch", QUERY),
        ],
        // A phone may install one of the tested harnesses, but not remove it.
        "thalamus-harness" => [
            ("harness.status", "unary", QUERY),
            ("harness.install", "unary", MUTATE),
        ],
        _ => return,
    };
    for (name, expected_delivery, expected_kind) in reviewed {
        let delivery = entry
            .operation_delivery
            .get(name)
            .map(OperationDelivery::wire_name)
            .unwrap_or("unary");
        if delivery != expected_delivery {
            continue;
        }
        let mut kinds = entry
            .roles
            .iter()
            .filter_map(|role| match role {
                ProviderRole::ManagementSurface { operations, .. } => Some(operations),
                _ => None,
            })
            .flatten()
            .filter(|op| op.name == name)
            .map(|op| &op.kind);
        if kinds.next() == Some(&expected_kind) && kinds.all(|kind| *kind == expected_kind) {
            let audiences = &mut declarations
                .entry((PhoneOperationSurface::Management, name.to_owned()))
                .or_default()
                .audiences;
            audiences.insert(PhoneAudience::Phone);
            if entry.module_id == "thalamus-harness" && name == "harness.status" {
                audiences.insert(PhoneAudience::App);
            }
        }
    }
}

fn parse_phone_operations(
    entry: &CatalogEntry,
    declaration: Option<&serde_json::Map<String, serde_json::Value>>,
) -> (PhoneOperations, Option<&'static str>) {
    let mut operations = PhoneOperations::new();
    let Some(declaration) = declaration else {
        return (operations, None);
    };
    if declaration
        .get("version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        return (operations, Some("unsupported declaration version"));
    }
    if serde_json::to_vec(declaration).map_or(true, |bytes| {
        bytes.len() > subc_protocol::provider_declarations::MAX_PROVIDER_DECLARATION_BYTES
    }) {
        return (operations, Some("declaration exceeds provider size limit"));
    }
    let Some(declared) = declaration
        .get("phone_operations")
        .and_then(serde_json::Value::as_array)
    else {
        return (operations, Some("phone_operations is not an array"));
    };
    let mut ignored = false;
    let mut app_only_display: BTreeMap<_, (Option<String>, Option<String>)> = BTreeMap::new();
    for operation in declared {
        let surface = match operation.get("surface").and_then(serde_json::Value::as_str) {
            Some("management") => PhoneOperationSurface::Management,
            Some("tool") => PhoneOperationSurface::Tool,
            _ => {
                ignored = true;
                continue;
            }
        };
        let Some(name) = operation.get("name").and_then(serde_json::Value::as_str) else {
            ignored = true;
            continue;
        };
        // Every client drops a catalog entry whose name breaks these rules, so
        // the phone could never call it (fed-wire §7.1: no dot in a tool's name).
        let can_cross = match surface {
            PhoneOperationSurface::Tool => fed_core::profile::valid_identifier(name),
            PhoneOperationSurface::Management => fed_core::profile::valid_operation_name(name),
        };
        let own_operation = entry.roles.iter().any(|role| match (surface, role) {
            (PhoneOperationSurface::Tool, ProviderRole::ToolProvider { tools, .. }) => {
                tools.iter().any(|tool| tool.name == name)
            }
            (
                PhoneOperationSurface::Management,
                ProviderRole::ManagementSurface { operations, .. },
            ) => operations.iter().any(|operation| operation.name == name),
            _ => false,
        });
        if !own_operation
            || !can_cross
            || fed_core::profile::CONSUMED_SERVICES.contains(&entry.module_id.as_str())
            || (surface == PhoneOperationSurface::Management
                && crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&name))
        {
            ignored = true;
            continue;
        }
        let Some(audiences) = operation
            .get("audience")
            .and_then(serde_json::Value::as_array)
        else {
            ignored = true;
            continue;
        };
        let audiences: BTreeSet<_> = audiences
            .iter()
            .filter_map(|audience| match audience.as_str() {
                Some("phone") => Some(PhoneAudience::Phone),
                Some("simulator") => Some(PhoneAudience::Simulator),
                Some("app") => Some(PhoneAudience::App),
                Some(audience) => {
                    tracing::debug!(target: "subc", module_name = %entry.module_id, %audience,
                        "ignoring unknown phone operation audience");
                    None
                }
                None => {
                    ignored = true;
                    None
                }
            })
            .collect();
        if !audiences.is_empty() {
            let key = (surface, name.to_owned());
            let display = |field, limit| {
                let text = operation.get(field)?.as_str()?;
                let safe = fed_core::pairing::display_safe(text);
                (safe == text && !safe.trim().is_empty() && safe.chars().count() <= limit)
                    .then_some(safe)
            };
            // Metadata for a phone must come from an entry intended for phones.
            if audiences.contains(&PhoneAudience::Phone) {
                let parsed = operations.entry(key.clone()).or_default();
                parsed.title = parsed.title.take().or_else(|| display("title", 60));
                parsed.description = parsed
                    .description
                    .take()
                    .or_else(|| display("description", 120));
            } else if audiences.contains(&PhoneAudience::App) {
                let fallback = app_only_display.entry(key.clone()).or_default();
                fallback.0 = fallback.0.take().or_else(|| display("title", 60));
                fallback.1 = fallback.1.take().or_else(|| display("description", 120));
            }
            operations
                .entry(key)
                .or_default()
                .audiences
                .extend(audiences);
        }
    }
    // An operation declared only for apps has no phone entry to take its text
    // from, so its own app entry names it on the desktop's access list. An
    // operation that reaches phones keeps phone-entry text only.
    for (key, (title, description)) in app_only_display {
        if let Some(parsed) = operations
            .get_mut(&key)
            .filter(|parsed| !parsed.audiences.contains(&PhoneAudience::Phone))
        {
            parsed.title = parsed.title.take().or(title);
            parsed.description = parsed.description.take().or(description);
        }
    }
    (
        operations,
        ignored.then_some("ignored invalid phone operation entries"),
    )
}

/// Tell the watchers of one module that its registration changed. `catalog.watch` reports only
/// a generation, so compare the module's entry after the list was read. Changes of other modules
/// then wake nobody.
fn publish_registration(
    watchers: &tokio::sync::watch::Sender<Option<serde_json::Value>>,
    entries: &[CatalogEntry],
    module: &str,
) {
    let next = entries
        .iter()
        .find(|entry| entry.module_id == module)
        .and_then(|entry| serde_json::to_value(entry).ok());
    watchers.send_if_modified(|previous| {
        if *previous == next {
            return false;
        }
        *previous = next;
        true
    });
}

impl CatalogClient {
    pub fn new(connection_file_path: &Path) -> Self {
        Self {
            connection_file_path: connection_file_path.to_path_buf(),
            stream: Mutex::new(None),
            next_corr: std::sync::atomic::AtomicU64::new(1),
            federated_providers: Default::default(),
            call_origin_daemon: Default::default(),
            probe_scope_capabilities: Default::default(),
            daemon_version: Default::default(),
            phone_declarations: Default::default(),
            phone_declarations_incomplete: Default::default(),
            fleet_guards: Default::default(),
            approvals_takes_taps: Default::default(),
            entorhinal_registration: Default::default(),
            agent_coordination: Default::default(),
            #[cfg(test)]
            scripted: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted(results: Vec<ScriptedCatalogResult>) -> Self {
        Self {
            connection_file_path: std::path::PathBuf::new(),
            stream: Mutex::new(None),
            next_corr: std::sync::atomic::AtomicU64::new(1),
            federated_providers: Default::default(),
            call_origin_daemon: Default::default(),
            probe_scope_capabilities: Default::default(),
            daemon_version: Default::default(),
            phone_declarations: Default::default(),
            phone_declarations_incomplete: Default::default(),
            fleet_guards: Default::default(),
            approvals_takes_taps: Default::default(),
            entorhinal_registration: Default::default(),
            agent_coordination: Default::default(),
            scripted: Some(ScriptedCatalog {
                results: std::sync::Mutex::new(results.into()),
                poll_count: std::sync::atomic::AtomicUsize::new(0),
                polls: tokio::sync::watch::channel(0).0,
                watch_generation: std::sync::atomic::AtomicU64::new(0),
                watch_updates: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn poll_count(&self) -> usize {
        self.scripted
            .as_ref()
            .map(|scripted| {
                scripted
                    .poll_count
                    .load(std::sync::atomic::Ordering::Relaxed)
            })
            .unwrap_or(0)
    }

    /// Wait until the scripted client has served `count` reads. A test can
    /// wait for the catalog hub's next read itself, however long the hub's
    /// previous publication takes on the blocking pool, instead of for a
    /// fixed number of scheduler turns.
    #[cfg(test)]
    pub(crate) async fn wait_for_polls(&self, count: usize) {
        let mut polls = self
            .scripted
            .as_ref()
            .expect("only a scripted catalog client counts reads")
            .polls
            .subscribe();
        let _ = polls.wait_for(|polled| *polled >= count).await;
    }

    #[cfg(test)]
    pub(crate) fn record_watch_generation(&self, generation: u64) {
        if let Some(scripted) = &self.scripted {
            scripted
                .watch_generation
                .store(generation, std::sync::atomic::Ordering::Relaxed);
            scripted
                .watch_updates
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    pub(crate) fn watch_generation(&self) -> u64 {
        self.scripted
            .as_ref()
            .unwrap()
            .watch_generation
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn watch_updates(&self) -> usize {
        self.scripted
            .as_ref()
            .unwrap()
            .watch_updates
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// `catalog.list` → generation + modules with any federatable surface.
    ///
    /// Modules whose ids violate fed identifier rules (e.g. contain `:` —
    /// which includes every `fed:*` re-export we ourselves registered) are
    /// dropped here: re-exporting a re-export would loop catalogs between
    /// peers, and §7.1 forbids `:` in snapshot module ids anyway.
    pub async fn list(&self) -> Result<LocalCatalog, CatalogClientError> {
        self.list_for_provider("callosum").await
    }

    pub(crate) async fn list_for_provider(
        &self,
        provider: &str,
    ) -> Result<LocalCatalog, CatalogClientError> {
        #[cfg(test)]
        if let Some(scripted) = self.scripted.as_ref() {
            let polled = scripted
                .poll_count
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            scripted.polls.send_replace(polled);
            let result = scripted
                .results
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pop_front()
                .expect("scripted catalog client exhausted");
            return match result {
                ScriptedCatalogResult::Catalog(catalog) => Ok(catalog),
                ScriptedCatalogResult::Blocked(catalog, gate) => {
                    gate.acquire()
                        .await
                        .expect("catalog read gate closed")
                        .forget();
                    Ok(catalog)
                }
                ScriptedCatalogResult::Transient(message) => Err(CatalogClientError::Io(message)),
                ScriptedCatalogResult::Incompatible(message) => {
                    Err(CatalogClientError::IncompatibleDaemon(message))
                }
            };
        }
        self.list_for_provider_with_timeout(provider, CONTROL_TIMEOUT)
            .await
    }

    #[cfg(test)]
    async fn list_with_timeout(
        &self,
        control_timeout: Duration,
    ) -> Result<LocalCatalog, CatalogClientError> {
        self.list_for_provider_with_timeout("callosum", control_timeout)
            .await
    }

    async fn list_for_provider_with_timeout(
        &self,
        provider: &str,
        control_timeout: Duration,
    ) -> Result<LocalCatalog, CatalogClientError> {
        // All changed-module reads share one budget, not one timeout per module.
        let deadline = tokio::time::Instant::now() + control_timeout;
        let mut cache = self.phone_declarations.lock().await;
        let (generation, modules, reconnected) =
            match self.catalog_read(None, control_timeout).await {
                Ok(result) => result,
                Err(error) => {
                    self.publish_fleet_guards(Default::default());
                    self.publish_approvals_takes_taps(false);
                    if self.stream.lock().await.is_none() {
                        *cache = PhoneDeclarationCache::default();
                    }
                    return Err(error);
                }
            };
        self.publish_fleet_guards(crate::fleet_carrier::guard_registry(&modules));
        self.publish_approvals_takes_taps(crate::fleet_carrier::approvals_takes_taps(&modules));
        publish_registration(
            &self.entorhinal_registration,
            &modules,
            crate::fleet_carrier::ENTORHINAL_MODULE,
        );
        publish_registration(
            &self.agent_coordination,
            &modules,
            crate::notice::AGENT_COORDINATION,
        );
        let mut next = if cache.provider == provider
            && !reconnected
            && cache
                .generation
                .is_none_or(|previous| previous <= generation)
        {
            cache.clone()
        } else {
            PhoneDeclarationCache {
                provider: provider.to_owned(),
                ..Default::default()
            }
        };
        let mut warnings = Vec::new();
        let mut incomplete = false;
        let live_modules: BTreeSet<_> = modules
            .iter()
            .map(|entry| entry.module_id.as_str())
            .collect();
        next.modules
            .retain(|id, _| live_modules.contains(id.as_str()));
        for entry in &modules {
            if !fed_core::profile::valid_identifier(&entry.module_id) {
                continue;
            }
            let previous = next.modules.get(&entry.module_id);
            let changed_digest = previous.is_none_or(|previous| {
                previous.parsed.effective_digest != entry.effective_declarations_digest
            });
            let raw = if entry.effective_declarations_digest.is_none() {
                None
            } else if changed_digest {
                let Some(remaining) = deadline
                    .checked_duration_since(tokio::time::Instant::now())
                    .filter(|remaining| !remaining.is_zero())
                else {
                    tracing::debug!(target: "subc", module_name = %entry.module_id,
                        "declaration read budget exhausted; retrying next poll");
                    incomplete = true;
                    continue;
                };
                let filtered = match self.catalog_read(Some(&entry.module_id), remaining).await {
                    Ok((_, filtered, _)) => filtered,
                    Err(error) => {
                        tracing::debug!(target: "subc", module_name = %entry.module_id, %error,
                            "declaration read failed; retrying next poll");
                        incomplete = true;
                        continue;
                    }
                };
                let filtered = filtered
                    .into_iter()
                    .find(|filtered| filtered.module_id == entry.module_id);
                let Some(filtered) = filtered.filter(|filtered| {
                    filtered.effective_declarations_digest == entry.effective_declarations_digest
                        && filtered.incarnation == entry.incarnation
                        && filtered.spawn == entry.spawn
                }) else {
                    tracing::debug!(target: "subc", module_name = %entry.module_id,
                        "catalog changed during declaration read; retrying next poll");
                    incomplete = true;
                    continue;
                };
                filtered
                    .effective_declarations
                    .and_then(|mut declarations| declarations.remove(provider))
            } else {
                previous.and_then(|previous| previous.raw.clone())
            };
            let surfaces = if raw.is_some() {
                phone_surface_names(entry)
            } else {
                BTreeSet::new()
            };
            // Only the declaration and its operation names affect validation.
            // Describe the current registration below even when parsing is reused.
            let (operations, warning) = if let Some(previous) =
                previous.filter(|previous| previous.raw == raw && previous.surfaces == surfaces)
            {
                (previous.parsed.operations.clone(), previous.warning)
            } else {
                #[cfg(test)]
                if raw.is_some() {
                    next.validations += 1;
                }
                parse_phone_operations(entry, raw.as_ref())
            };
            // Warnings describe the module once per catalog change, not every poll.
            if let Some(warning) =
                warning.filter(|_| changed_digest || cache.generation != Some(generation))
            {
                warnings.push((&entry.module_id, warning));
            }
            let parsed = ModulePhoneDeclaration::for_entry(entry, operations);
            next.modules.insert(
                entry.module_id.clone(),
                CachedPhoneDeclaration {
                    raw,
                    parsed,
                    surfaces,
                    warning,
                },
            );
        }
        let phone_declarations: Arc<BTreeMap<_, _>> = modules
            .iter()
            .filter(|entry| fed_core::profile::valid_identifier(&entry.module_id))
            .map(|entry| {
                let mut parsed = next
                    .modules
                    .get(&entry.module_id)
                    .filter(|cached| {
                        cached.parsed.effective_digest == entry.effective_declarations_digest
                    })
                    .map_or_else(
                        || ModulePhoneDeclaration {
                            unread: entry.effective_declarations_digest.is_some(),
                            ..ModulePhoneDeclaration::for_entry(entry, PhoneOperations::new())
                        },
                        |cached| cached.parsed.clone(),
                    );
                if !parsed.unread {
                    // A matching digest does not imply the live operation kinds,
                    // delivery, and spawn verification are unchanged.
                    add_reviewed_phone_operations(entry, &mut parsed.operations);
                }
                (entry.module_id.clone(), parsed)
            })
            .collect::<BTreeMap<_, _>>()
            .into();
        let drain_offers = if self.stream.lock().await.is_some() {
            next.project_offers(&modules, &phone_declarations)
        } else {
            next.running_offers.clear();
            None
        };
        next.generation = Some(generation);
        // Keep the last successful read for retry bookkeeping, but publish no
        // grants for an unread digest. Registration tracking still uses the
        // current unfiltered catalog entry, even without any declarations.
        *cache = next;
        self.phone_declarations_incomplete
            .store(incomplete, std::sync::atomic::Ordering::Release);
        for (module, warning) in warnings {
            tracing::warn!(target: "subc", module_name = %module, detail = %warning,
                "ignored part of a module's phone declaration");
        }
        let sharing = crate::sharing::Declarations::from_catalog(&modules);
        *self
            .federated_providers
            .write()
            .unwrap_or_else(|p| p.into_inner()) = federated_provider_registrations(&modules);
        let mut operation_metadata = BTreeMap::new();
        let modules = modules
            .into_iter()
            .filter_map(|mut entry| {
                let metadata = CatalogOperationMetadata {
                    titles: std::mem::take(&mut entry.operation_titles),
                    groups: std::mem::take(&mut entry.operation_groups),
                    requires: std::mem::take(&mut entry.operation_requires),
                };
                let module = local_module_from_catalog_entry(entry)?;
                if !(metadata.titles.is_empty()
                    && metadata.groups.is_empty()
                    && metadata.requires.is_empty())
                {
                    operation_metadata.insert(module.module_id.clone(), metadata);
                }
                Some(module)
            })
            .collect();
        Ok(LocalCatalog {
            generation,
            outbound_projection_revision: None,
            modules,
            sharing,
            phone_declarations,
            operation_metadata,
            drain_offers,
        })
    }

    pub fn fleet_guards(&self) -> tokio::sync::watch::Receiver<crate::fleet_carrier::Guards> {
        self.fleet_guards.subscribe()
    }

    /// Whether Approvals, which reads the key book without being a guard, asks
    /// for the second keys of devices.
    pub fn approvals_takes_taps(&self) -> tokio::sync::watch::Receiver<bool> {
        self.approvals_takes_taps.subscribe()
    }

    fn publish_approvals_takes_taps(&self, next: bool) {
        self.approvals_takes_taps
            .send_if_modified(|previous| std::mem::replace(previous, next) != next);
    }

    fn publish_fleet_guards(&self, next: crate::fleet_carrier::Guards) {
        self.fleet_guards.send_if_modified(|previous| {
            if *previous == next {
                return false;
            }
            *previous = next;
            true
        });
    }

    pub fn entorhinal_registration(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<serde_json::Value>> {
        self.entorhinal_registration.subscribe()
    }

    /// Changes when Agent Coordination starts, stops or restarts.
    pub fn agent_coordination(&self) -> crate::notice::Registration {
        self.agent_coordination.subscribe()
    }

    pub(crate) fn phone_declarations_incomplete(&self) -> bool {
        self.phone_declarations_incomplete
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Ask the daemon for the current advertisement, not the last projected
    /// peer catalog, which can retain offers through a module restart.
    /// The capabilities all come from one read, so callers can ask for several.
    /// An unreachable catalog cannot establish what the module provides.
    pub(crate) async fn running_module_provides<const N: usize>(
        &self,
        module: &str,
        capabilities: [&str; N],
    ) -> Option<[bool; N]> {
        let (_, entries, _) = self.catalog_read(None, CONTROL_TIMEOUT).await.ok()?;
        Some(capabilities.map(|capability| {
            entries.iter().any(|entry| {
                entry.module_id == module
                    && matches!(entry.state, None | Some(CatalogState::Running))
                    && entry
                        .capabilities
                        .as_ref()
                        .is_some_and(|caps| caps.provides.iter().any(|name| name == capability))
            })
        }))
    }

    async fn catalog_read(
        &self,
        module_id: Option<&str>,
        control_timeout: Duration,
    ) -> Result<(u64, Vec<CatalogEntry>, bool), CatalogClientError> {
        let mut guard = self.stream.lock().await;
        let reconnected = guard.is_none();
        // A filtered read belongs to the full snapshot's connection. If that
        // connection ended, the next full read must establish the new baseline.
        if reconnected && module_id.is_some() {
            return Err(CatalogClientError::ConnectionClosed);
        }
        let corr = next_nonzero_corr(&self.next_corr);
        let body = serde_json::to_vec(&ClientControlRequest::CatalogList {
            module_id: module_id.map(str::to_owned),
        })
        .expect("catalog.list serialization cannot fail");
        // Channel 0 is the control channel; its reserved epoch is 0 (subc wire
        // v1-final: epochs are per-route, control never rebinds).
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            corr,
            body,
        )
        .expect("control frame build cannot fail");

        let result = timeout(control_timeout, async {
            if guard.is_none() {
                *guard = Some(self.connect_catalog().await?);
            }
            let stream = guard.as_mut().expect("just installed");
            write_frame(stream, &frame).await.map_err(io_err)?;
            loop {
                let frame = read_frame(stream)
                    .await
                    .map_err(io_err)?
                    .ok_or(CatalogClientError::ConnectionClosed)?;
                if frame.header.channel == 0
                    && frame.header.corr == corr
                    && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
                {
                    return Ok(frame);
                }
            }
        })
        .await;

        let frame = match result {
            Ok(Ok(frame)) => frame,
            Ok(Err(e)) => {
                *guard = None; // force reconnect next time
                return Err(e);
            }
            Err(_) => {
                *guard = None;
                return Err(CatalogClientError::Timeout);
            }
        };

        if frame.header.ty == FrameType::Error {
            return Err(CatalogClientError::Rejected(
                String::from_utf8_lossy(&frame.body).into_owned(),
            ));
        }
        let response = decode_catalog_response(&frame.body).map_err(|e| {
            CatalogClientError::Rejected(format!("undecodable catalog.list response: {e}"))
        })?;
        let ClientControlResponse::CatalogList {
            generation,
            mut modules,
            ..
        } = response
        else {
            return Err(CatalogClientError::Rejected(
                "catalog.list answered with a different op".to_string(),
            ));
        };

        // Keep offers and sharing settings through startup and restart. Older
        // daemons omit state and only list connected modules.
        modules.retain(|entry| {
            matches!(
                entry.state,
                None | Some(
                    CatalogState::Running | CatalogState::Starting | CatalogState::Restarting
                )
            )
        });
        Ok((generation, modules, reconnected))
    }

    async fn connect(&self) -> Result<TcpStream, CatalogClientError> {
        let conn = connection_file::read(&self.connection_file_path)
            .map_err(|e| CatalogClientError::Connect(e.to_string()))?;
        conn.validate()
            .map_err(|e| CatalogClientError::IncompatibleDaemon(e.to_string()))?;
        conn.validate_wire_version(subc_protocol::PROTOCOL_VERSION)
            .map_err(|e| CatalogClientError::IncompatibleDaemon(e.to_string()))?;
        let endpoint = conn
            .endpoints
            .first()
            .ok_or_else(|| CatalogClientError::Connect("no endpoints".to_string()))?;
        let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
            .await
            .map_err(|e| CatalogClientError::Connect(e.to_string()))?;
        authenticate_client(&mut stream, &conn, Duration::from_secs(2))
            .await
            .map_err(|e| CatalogClientError::Connect(e.to_string()))?;
        *self
            .daemon_version
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(conn.daemon_ver);
        Ok(stream)
    }

    pub(crate) fn daemon_version(&self) -> Option<String> {
        self.daemon_version
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn supports_call_origin(&self) -> bool {
        self.call_origin_daemon
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Refuse org-member reach unless this daemon advertises the semantic
    /// guarantee that it relays admission facts instead of silently stripping
    /// the additive route.open field.
    pub async fn ensure_admission_facts_relay(&self) -> Result<(), CatalogClientError> {
        self.admission_facts_with_connector(CONTROL_TIMEOUT, self.connect())
            .await
    }

    async fn admission_facts_with_connector(
        &self,
        control_timeout: Duration,
        connector: impl std::future::Future<Output = Result<TcpStream, CatalogClientError>>,
    ) -> Result<(), CatalogClientError> {
        let capabilities = self
            .server_capabilities_with_connector(control_timeout, connector)
            .await?;
        if capabilities
            .iter()
            .any(|capability| capability == ADMISSION_FACTS_RELAY_CAPABILITY)
        {
            Ok(())
        } else {
            Err(CatalogClientError::MissingCapability(
                ADMISSION_FACTS_RELAY_CAPABILITY.to_string(),
            ))
        }
    }

    pub(crate) async fn supports_federated_scopes(&self) -> Result<bool, CatalogClientError> {
        self.probe_scope_capabilities
            .store(true, std::sync::atomic::Ordering::Release);
        self.federated_scopes_with_connector(CONTROL_TIMEOUT, self.connect())
            .await
    }

    async fn federated_scopes_with_connector(
        &self,
        control_timeout: Duration,
        connector: impl std::future::Future<Output = Result<TcpStream, CatalogClientError>>,
    ) -> Result<bool, CatalogClientError> {
        let capabilities = self
            .server_capabilities_with_connector(control_timeout, connector)
            .await?;
        Ok(self.record_scope_capabilities(&capabilities))
    }

    fn record_scope_capabilities(&self, capabilities: &[String]) -> bool {
        let v1 = has_federated_scope_capability(capabilities);
        self.call_origin_daemon.store(
            v1 && capabilities
                .iter()
                .any(|cap| cap == SCOPE_FEDERATED_V2_CAPABILITY),
            std::sync::atomic::Ordering::Release,
        );
        v1
    }

    async fn connect_catalog(&self) -> Result<TcpStream, CatalogClientError> {
        if !self
            .probe_scope_capabilities
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return self.connect().await;
        }
        let mut stream = self.connect().await?;
        match timeout(CONTROL_TIMEOUT, self.server_capabilities(&mut stream)).await {
            Ok(Ok(capabilities)) => {
                self.record_scope_capabilities(&capabilities);
                Ok(stream)
            }
            // A failed probe isn't a confirmed change in scope support. Keep the
            // last answer and allow catalog.list on a fresh socket.
            _ => self.connect().await,
        }
    }

    async fn server_capabilities_with_connector(
        &self,
        control_timeout: Duration,
        connector: impl std::future::Future<Output = Result<TcpStream, CatalogClientError>>,
    ) -> Result<Vec<String>, CatalogClientError> {
        timeout(control_timeout, async {
            let mut stream = connector.await?;
            self.server_capabilities(&mut stream).await
        })
        .await
        .map_err(|_| CatalogClientError::Timeout)?
    }

    async fn server_capabilities(
        &self,
        stream: &mut TcpStream,
    ) -> Result<Vec<String>, CatalogClientError> {
        let corr = next_nonzero_corr(&self.next_corr);
        let body = serde_json::to_vec(&ClientControlRequest::ServerDescribe {})
            .expect("server.describe serialization cannot fail");
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            corr,
            body,
        )
        .expect("server.describe frame build cannot fail");
        let frame = async {
            write_frame(stream, &frame).await.map_err(io_err)?;
            loop {
                let frame = read_frame(stream)
                    .await
                    .map_err(io_err)?
                    .ok_or(CatalogClientError::ConnectionClosed)?;
                if frame.header.channel == 0
                    && frame.header.corr == corr
                    && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
                {
                    return Ok(frame);
                }
            }
        }
        .await;
        frame.and_then(|frame| {
            if frame.header.ty == FrameType::Error {
                return Err(CatalogClientError::Rejected(
                    String::from_utf8_lossy(&frame.body).into_owned(),
                ));
            }
            let response: ClientControlResponse =
                serde_json::from_slice(&frame.body).map_err(|e| {
                    CatalogClientError::Rejected(format!(
                        "undecodable server.describe response: {e}"
                    ))
                })?;
            let ClientControlResponse::ServerDescribe { capabilities, .. } = response else {
                return Err(CatalogClientError::Rejected(
                    "server.describe answered with a different op".to_string(),
                ));
            };
            Ok(capabilities)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FederatedProviderRegistration {
    pub(crate) declares_federated: bool,
    pub(crate) principal: Option<subc_protocol::Principal>,
    pub(crate) incarnation: Option<String>,
    pub(crate) spawn: Option<u64>,
}

fn federated_provider_registrations(
    entries: &[CatalogEntry],
) -> HashMap<String, FederatedProviderRegistration> {
    entries
        .iter()
        .map(|entry| {
            let declares_federated = entry.capabilities.as_ref().is_some_and(|caps| {
                caps.provides
                    .iter()
                    .any(|cap| cap == subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY)
            });
            (
                entry.module_id.clone(),
                FederatedProviderRegistration {
                    declares_federated,
                    principal: (declares_federated && entry.nonce_verified).then(|| {
                        subc_protocol::Principal::Reserved {
                            module_id: entry.module_id.clone(),
                        }
                    }),
                    incarnation: entry.incarnation.clone(),
                    spawn: entry.spawn,
                },
            )
        })
        .collect()
}

fn has_federated_scope_capability(capabilities: &[String]) -> bool {
    capabilities
        .iter()
        .any(|capability| capability == subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY)
}

// Older daemons reject the new stamp fields. Use the subc-protocol crate's
// constant when adopting its 0.37.5 release.
const SCOPE_FEDERATED_V2_CAPABILITY: &str = "scope-federated/v2";

#[cfg(test)]
mod daemon_version_tests {
    use super::*;
    #[tokio::test]
    async fn catalog_records_authenticated_daemon_version() {
        for version in ["0.44.4", "0.44.5", "0.45.0", "0.44.5-rc.1"] {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let root =
                std::env::temp_dir().join(format!("fed-deferred-version-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let path = root.join("connection.json");
            let key = vec![7; connection_file::MIN_KEY_LEN];
            let id = [0; connection_file::DAEMON_ID_LEN];
            connection_file::write_atomic(
                &path,
                &connection_file::ConnectionInfo {
                    schema: connection_file::SCHEMA_VERSION,
                    wire_version: Some(subc_protocol::PROTOCOL_VERSION),
                    endpoints: vec![connection_file::Endpoint {
                        host: "127.0.0.1".into(),
                        port,
                    }],
                    key: key.clone(),
                    daemon_id: id,
                    pid: std::process::id(),
                    daemon_ver: version.into(),
                },
            )
            .unwrap();
            let task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                subc_transport::authenticate_server(
                    &mut stream,
                    &key,
                    &id,
                    "test",
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            });
            let client = CatalogClient::new(&path);
            assert_eq!(client.daemon_version(), None);
            let stream = client.connect().await.unwrap();
            assert_eq!(client.daemon_version().as_deref(), Some(version));
            drop(stream);
            task.await.unwrap();
            std::fs::remove_dir_all(root).ok();
        }
    }
}

/// Mint a channel-0 correlation while skipping its reserved zero value.
fn next_nonzero_corr(counter: &std::sync::atomic::AtomicU64) -> u64 {
    let corr = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if corr == 0 {
        // Channel 0 reserves correlation zero, including after the counter wraps.
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    } else {
        corr
    }
}

fn io_err(e: impl std::fmt::Display) -> CatalogClientError {
    CatalogClientError::Io(e.to_string())
}

#[derive(Debug)]
pub enum CatalogClientError {
    Connect(String),
    IncompatibleDaemon(String),
    Io(String),
    Timeout,
    ConnectionClosed,
    Rejected(String),
    MissingCapability(String),
}

impl std::fmt::Display for CatalogClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "catalog connect: {e}"),
            Self::IncompatibleDaemon(e) => write!(f, "incompatible catalog daemon: {e}"),
            Self::Io(e) => write!(f, "catalog io: {e}"),
            Self::Timeout => f.write_str("catalog.list timed out"),
            Self::ConnectionClosed => f.write_str("catalog connection closed"),
            Self::Rejected(e) => write!(f, "catalog.list rejected: {e}"),
            Self::MissingCapability(capability) => {
                write!(f, "daemon lacks required capability: {capability}")
            }
        }
    }
}

impl std::error::Error for CatalogClientError {}

/// Decode a channel-0 response, reading an omitted management concurrency as
/// serial.
///
/// The SDK's typed decode defaults an omitted management-surface concurrency
/// to `module_managed`, but a missing management capacity must be serial
/// here. The typed decode alone cannot say whether the field was present, so a
/// second pass over the same bytes records only that, per role, without
/// building a `serde_json::Value` tree of the whole catalog. The response runs
/// to hundreds of kilobytes on a machine with many modules, and an owned tree
/// copies every key and string in it once more on each catalog refresh.
///
/// Public, though hidden, only so an integration test can count its
/// allocations with a counting global allocator.
#[doc(hidden)]
pub fn decode_catalog_response(body: &[u8]) -> Result<ClientControlResponse, serde_json::Error> {
    let mut response: ClientControlResponse = serde_json::from_slice(body)?;
    if let ClientControlResponse::CatalogList { modules, .. } = &mut response {
        // Both passes read the same JSON arrays, so modules and roles line up
        // by position.
        let declared: CatalogConcurrencyPresence = serde_json::from_slice(body)?;
        for (entry, declared) in modules.iter_mut().zip(declared.modules) {
            for (role, declared) in entry.roles.iter_mut().zip(declared.roles) {
                if let ProviderRole::ManagementSurface { concurrency, .. } = role {
                    if !declared.concurrency {
                        *concurrency = Concurrency::Serial;
                    }
                }
            }
        }
    }
    Ok(response)
}

/// Which provider roles in a `catalog.list` response declare `concurrency`.
/// Every other field is skipped unread.
#[derive(serde::Deserialize)]
struct CatalogConcurrencyPresence {
    #[serde(default)]
    modules: Vec<ModuleConcurrencyPresence>,
}

#[derive(serde::Deserialize)]
struct ModuleConcurrencyPresence {
    #[serde(default)]
    roles: Vec<RoleConcurrencyPresence>,
}

#[derive(serde::Deserialize)]
struct RoleConcurrencyPresence {
    /// True when the role carries the field at all, whatever its value.
    #[serde(default, deserialize_with = "field_is_present")]
    concurrency: bool,
}

fn field_is_present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    <serde::de::IgnoredAny as serde::Deserialize>::deserialize(deserializer)?;
    Ok(true)
}

fn map_concurrency(c: &Concurrency) -> WireConcurrency {
    match c {
        Concurrency::Serial => WireConcurrency::Serial,
        Concurrency::ModuleManaged => WireConcurrency::ModuleManaged,
        Concurrency::StatelessParallel => WireConcurrency::StatelessParallel,
    }
}

/// How much parallelism a concurrency value allows, least first: `Serial`
/// allows one call at a time in order, `ModuleManaged` allows concurrent calls
/// that the module orders itself, `StatelessParallel` promises no ordering.
fn concurrency_rank(concurrency: WireConcurrency) -> u8 {
    match concurrency {
        WireConcurrency::Serial => 0,
        WireConcurrency::ModuleManaged => 1,
        WireConcurrency::StatelessParallel => 2,
    }
}

/// Fold one more role's concurrency into a surface's, keeping the strictest
/// and warning when two roles of the same kind disagree.
fn merge_role_concurrency(
    module_id: &str,
    surface: &str,
    merged: Option<WireConcurrency>,
    role: WireConcurrency,
) -> WireConcurrency {
    let Some(merged) = merged else {
        return role;
    };
    if merged == role {
        return merged;
    }
    let strictest = if concurrency_rank(role) < concurrency_rank(merged) {
        role
    } else {
        merged
    };
    tracing::warn!(target: "subc", module_name = module_id, surface, declared = ?merged,
        other = ?role, shown = ?strictest,
        "a module declares roles of one surface with different concurrency; peers are shown the stricter one");
    strictest
}

fn warn_duplicate_role_entry(module_id: &str, kind: &str, name: &str) {
    tracing::warn!(target: "subc", module_name = module_id, entry = kind, operation = name,
        "a module declares a tool or operation in more than one role; peers are shown the first declaration");
}

fn map_execution_mode(m: ExecutionMode) -> WireExecutionMode {
    match m {
        ExecutionMode::Pure => WireExecutionMode::Pure,
        ExecutionMode::Mutating => WireExecutionMode::Mutating,
        ExecutionMode::Unfenceable => WireExecutionMode::Unfenceable,
    }
}

fn map_operation_kind(kind: ManagementOperationKind) -> WireOpKind {
    match kind {
        ManagementOperationKind::Query => WireOpKind::Query,
        ManagementOperationKind::Mutate => WireOpKind::Mutate,
    }
}

/// Maps one local catalog entry to the module this node advertises to peers.
///
/// `entry.ready` is deliberately NOT consulted. It says whether the module
/// currently accepts new route binds, and it flips while a module warms up.
/// Withholding a not-ready module would make it leave and rejoin the peer
/// catalog on every warm-up, and each departure tears down and re-registers
/// the peer's provider re-export. A call that lands during warm-up already
/// gets a retryable `module_warming` from the daemon, which is the right
/// answer for a transient condition; catalog membership is not.
fn local_module_from_catalog_entry(entry: CatalogEntry) -> Option<LocalModule> {
    if !fed_core::profile::valid_identifier(&entry.module_id) {
        return None;
    }

    let module_id = entry.module_id;
    let module_version = entry.module_version.unwrap_or_else(|| {
        // `None` means an older daemon predates the module-version field.
        "unversioned".to_string()
    });
    // Keep every declared delivery string, including values this build doesn't
    // know. `LocalModule::is_watch_operation` treats only "watch" on a query
    // operation as subscribable. A daemon too old to project the field sends
    // none, so every operation stays unary.
    let operation_delivery = entry
        .operation_delivery
        .iter()
        .map(|(op, delivery)| (op.clone(), delivery.wire_name().to_string()))
        .collect();
    // Payload limits are copied as declared. `LocalModule::payload_max_bytes`
    // decides which ones count, so the checks live in one place for both the
    // peer catalog and call admission. A daemon too old to project the field
    // sends none, so no operation accepts framed calls.
    let operation_payload = entry
        .operation_payload
        .iter()
        .map(|(op, payload)| (op.clone(), payload.max_bytes() as u64))
        .collect();
    // subc accepts a manifest that declares more than one role of the same
    // kind, and `catalog.list` reports every one of them. All of them are
    // merged here: keeping only the last would hide the tools or operations
    // of the others from peers. A name declared twice keeps its first
    // declaration. Concurrency is one value per surface on the wire, so roles
    // that disagree advertise the strictest of their values; a peer then
    // never sends more parallel calls than any of the roles allows.
    let mut concurrency: Option<WireConcurrency> = None;
    let mut tools: Vec<LocalTool> = Vec::new();
    let mut management_concurrency: Option<WireConcurrency> = None;
    let mut operations: Vec<ManagementOp> = Vec::new();
    let mut management_schema: Option<serde_json::Value> = None;

    for role in entry.roles {
        match role {
            ProviderRole::ToolProvider {
                tools: role_tools,
                concurrency: role_concurrency,
                ..
            } => {
                if role_tools.is_empty() {
                    continue;
                }
                concurrency = Some(merge_role_concurrency(
                    &module_id,
                    "tool",
                    concurrency,
                    map_concurrency(&role_concurrency),
                ));
                for tool in role_tools {
                    if tools.iter().any(|known| known.name == tool.name) {
                        warn_duplicate_role_entry(&module_id, "tool", &tool.name);
                        continue;
                    }
                    tools.push(LocalTool {
                        name: tool.name,
                        description: tool.description,
                        execution_mode: map_execution_mode(tool.execution_mode),
                        schema: tool.schema,
                    });
                }
            }
            ProviderRole::ManagementSurface {
                operations: role_operations,
                config_schema,
                concurrency: role_concurrency,
                ..
            } => {
                management_concurrency = Some(merge_role_concurrency(
                    &module_id,
                    "management",
                    management_concurrency,
                    map_concurrency(&role_concurrency),
                ));
                if role_operations.is_empty() {
                    continue;
                }
                match &management_schema {
                    None => management_schema = Some(config_schema),
                    Some(first) if *first != config_schema => {
                        tracing::warn!(target: "subc", module_name = %module_id,
                        "a module declares management roles with different config schemas; peers are shown the first one")
                    }
                    Some(_) => {}
                }
                for operation in role_operations {
                    if operations.iter().any(|known| known.name == operation.name) {
                        warn_duplicate_role_entry(
                            &module_id,
                            "management operation",
                            &operation.name,
                        );
                        continue;
                    }
                    operations.push(ManagementOp {
                        payload_max_bytes: None,
                        name: operation.name,
                        kind: map_operation_kind(operation.kind),
                    });
                }
            }
            ProviderRole::PipelineStage { .. } | ProviderRole::InternalService { .. } => {}
        }
    }

    let management = management_schema.map(|config_schema| ManagementSurface {
        operations,
        config_schema,
    });
    let management_concurrency = management_concurrency.unwrap_or(WireConcurrency::Serial);

    if tools.is_empty() && management.is_none() {
        return None;
    }

    Some(LocalModule {
        module_id,
        module_version,
        provides: entry
            .capabilities
            .map(|caps| caps.provides)
            .unwrap_or_default(),
        concurrency,
        tools,
        management,
        management_concurrency,
        operation_payload,
        operation_delivery,
    })
}

/// Reverse mappings for building re-export manifests.
pub fn to_subc_concurrency(c: WireConcurrency) -> Concurrency {
    match c {
        WireConcurrency::Serial => Concurrency::Serial,
        WireConcurrency::ModuleManaged => Concurrency::ModuleManaged,
        WireConcurrency::StatelessParallel => Concurrency::StatelessParallel,
    }
}

pub fn to_subc_execution_mode(m: WireExecutionMode) -> ExecutionMode {
    match m {
        WireExecutionMode::Pure => ExecutionMode::Pure,
        WireExecutionMode::Mutating => ExecutionMode::Mutating,
        WireExecutionMode::Unfenceable => ExecutionMode::Unfenceable,
    }
}

pub fn to_subc_operation_kind(kind: WireOpKind) -> ManagementOperationKind {
    match kind {
        WireOpKind::Query => ManagementOperationKind::Query,
        WireOpKind::Mutate => ManagementOperationKind::Mutate,
    }
}

/// The production [`LocalDispatch`]: the per-peer face over one shared
/// `SubcConsumer`. The consumer connection is shared across peers; identity
/// carries no project. Its session comes from the profile; its `harness` field
/// is `fed-<class>:<fingerprint>`, identifying the peer's current device class
/// and public-key fingerprint.
pub struct PeerDispatch {
    inner: Arc<ConsumerDispatchShared>,
    identity: Arc<dyn Fn() -> BindIdentity + Send + Sync>,
    pending_cancels: Arc<PendingCancels>,
    federated_peer: Option<fed_core::identity::PublicKey>,
    pairing_counter: Option<u64>,
    approver_offer_session: Option<tokio_util::sync::CancellationToken>,
    /// The peer's display name, for the notice a consent-key replacement
    /// posts.
    peer_name: String,
    own_declared_operations: Option<crate::runtime::declared_operations::OwnDeclaredOperations>,
    release_proof: Option<Arc<crate::runtime::ReleaseProof>>,
    batch_offers: Option<crate::remote_pairing_batch::PeerOffers>,
    before_send: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

/// The shared consumer connection behind every [`PeerDispatch`].
pub struct ConsumerDispatchShared {
    target_pins: std::sync::atomic::AtomicBool,
    pub(crate) catalog_refresh_requested: tokio::sync::Notify,
    pub(crate) remote_provider_registrations: crate::runtime::remote_providers::Registrations,
    pub(crate) federated_scopes:
        std::sync::OnceLock<Arc<crate::runtime::federated::FederatedScopes>>,
    /// Serves the phone consent-key operations in-process. Unset only before
    /// startup installs it; a call meanwhile is refused as not sent.
    consent_keys: std::sync::OnceLock<Arc<crate::consent_key::ConsentKeys>>,
    presence: std::sync::OnceLock<Arc<crate::presence::PresenceRegistry>>,
    /// Always `Some` once [`Self::connect`] has returned; only the test
    /// build's [`Self::disconnected`] holds `None`. Keeping the one type in
    /// both builds means every caller handles a missing consumer the same
    /// way, through [`Self::consumer`], instead of a test-only branch beside
    /// a production one.
    consumer: Option<Arc<SubcConsumer>>,
    #[cfg(test)]
    test_hooks: DispatchTestHooks,
    /// Routes ended that callosum knows about: watch routes it closed itself,
    /// and the daemon's `route.closing` / `route.closed` notices. Frames still
    /// in flight when a route ends reach the SDK after it let the route go,
    /// and are counted as dropped route frames; this count is how the
    /// dropped-frame report tells those apart from drops nothing explains.
    route_endings: Arc<std::sync::atomic::AtomicU64>,
    /// The `build_class` each managed route was last opened with, keyed by
    /// the route's bind identity minus that field plus its target: the SDK
    /// keys its managed-route cache without `build_class`, so callosum
    /// closes and reopens the route itself when the class changes. A route
    /// whose class never changes is never touched, so caching is otherwise
    /// exactly as before.
    route_build_classes: std::sync::Mutex<HashMap<RouteBuildClassKey, RouteBuildClassState>>,
    /// Calls between choosing a bind key and finishing, per key. A key's
    /// build-class record is kept while any of them may still bind a route
    /// under it, even before that route holds credit.
    route_build_class_users: std::sync::Mutex<HashMap<RouteBuildClassKey, usize>>,
}

struct RouteBuildClassState {
    class: Option<String>,
    closing: Option<Arc<RouteCloseTask>>,
}

/// One call's use of a bind key; see
/// [`ConsumerDispatchShared::use_route_build_class`].
pub(crate) struct RouteBuildClassUse {
    shared: std::sync::Weak<ConsumerDispatchShared>,
    key: RouteBuildClassKey,
}

impl Drop for RouteBuildClassUse {
    fn drop(&mut self) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let last = {
            let mut users = shared
                .route_build_class_users
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            match users.get_mut(&self.key) {
                Some(count) if *count > 1 => {
                    *count -= 1;
                    false
                }
                Some(_) => {
                    users.remove(&self.key);
                    true
                }
                None => false,
            }
        };
        if last {
            if let Some(scopes) = shared.federated_scopes.get() {
                scopes.forget_unbound_build_class(&self.key);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RouteCloseResult {
    pub(crate) at: tokio::time::Instant,
    pub(crate) closed: bool,
}

/// The SDK's close is cancel-safe as of subc-client-rs 0.38.2. Keep the close in
/// an independent task so route credit is released only after the close finishes
/// and its provider GOODBYE delivery grace has elapsed.
pub(crate) struct RouteCloseTask {
    finished: std::sync::Mutex<Option<RouteCloseResult>>,
    changed: tokio::sync::Notify,
    route_wake: Option<Arc<tokio::sync::Notify>>,
}

impl RouteCloseTask {
    pub(crate) fn new(route_wake: Option<Arc<tokio::sync::Notify>>) -> Arc<Self> {
        Arc::new(Self {
            finished: Default::default(),
            changed: Default::default(),
            route_wake,
        })
    }

    pub(crate) fn start(
        self: &Arc<Self>,
        close: impl std::future::Future<Output = bool> + Send + 'static,
    ) {
        let finish = FinishRouteClose {
            task: Arc::clone(self),
            closed: false,
        };
        tokio::spawn(async move {
            let mut finish = finish;
            finish.closed = close.await;
        });
    }
}

/// Publishes a route close as finished when it is dropped: after the close
/// returns, and also when the close unwinds or its task is dropped, so
/// nothing waiting for the close waits forever. A close that did not return
/// is reported as failed.
struct FinishRouteClose {
    task: Arc<RouteCloseTask>,
    closed: bool,
}

impl Drop for FinishRouteClose {
    fn drop(&mut self) {
        self.task
            .finished
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_or_insert(RouteCloseResult {
                at: tokio::time::Instant::now(),
                closed: self.closed,
            });
        self.task.changed.notify_waiters();
        if let Some(wake) = &self.task.route_wake {
            wake.notify_waiters();
        }
    }
}

impl RouteCloseTask {
    pub(crate) fn finished_at(&self) -> Option<tokio::time::Instant> {
        self.finished
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .and_then(|result| result.closed.then_some(result.at))
    }

    /// Whether the close has returned, whether or not it succeeded.
    pub(crate) fn is_finished(&self) -> bool {
        self.finished
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    pub(crate) async fn wait(&self) -> RouteCloseResult {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(result) = *self.finished.lock().unwrap_or_else(|p| p.into_inner()) {
                return result;
            }
            changed.await;
        }
    }
}

enum CloseRegistration {
    Tracked,
    Rebind,
    Watch,
}

/// Frames the SDK received and could not deliver.
///
/// The four counters mean different things, and only the push counters can
/// stand for output a caller went without:
///
/// - `route_frames` counts frames on a route channel the SDK no longer holds
///   (or never held): the route was closed by callosum, ended by the daemon's
///   GOODBYE, or belonged to an earlier connection. The SDK settles every
///   request on a route before it lets the route go, so these frames reach
///   no caller that is still waiting for a success: a request still pending
///   on such a route has already ended, or ends, with an error. Most are
///   frames that were in flight when the route ended, such as a module's
///   answer to the Cancel of a subscription callosum ended.
/// - `pushes_no_receiver` counts `Push` frames on a live route with no push
///   receiver. Callosum registers none on the routes it holds, so a module
///   that pushes toward a federated caller has those pushes dropped here
///   while the call's own result still arrives.
///
/// Not counted at all: `StreamData` for a unary call (the SDK discards it
/// without a count) and any frame for a request the SDK already settled on a
/// route it still holds.
///
/// These are the SDK's own lifetime counters, cumulative and monotonic. They
/// are sampled rather than reset, so a reader must compare against its
/// previous sample; the value alone says nothing about when the loss happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DroppedFrameCounts {
    /// Frames on a route channel the SDK no longer holds, plus `route.poll`
    /// answers that name a different route than the one asked about.
    pub route_frames: u64,
    /// `Push` frames on a live route that had no registered receiver -- the
    /// case callosum produces, because it never registers one.
    pub pushes_no_receiver: u64,
    /// `Push` frames dropped because a registered receiver's buffer was full.
    pub pushes_receiver_full: u64,
    /// Control-channel pushes dropped.
    pub control_pushes: u64,
}

impl DroppedFrameCounts {
    /// The per-counter increase since `earlier`.
    ///
    /// Saturating rather than wrapping: the counters are monotonic in the SDK,
    /// so a decrease means the consumer was replaced (a reconnect builds a new
    /// one starting at zero). Reporting a huge wrapped delta for that case
    /// would be a false alarm, and reporting zero is honest -- the new
    /// consumer's own first sample carries whatever it drops.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            route_frames: self.route_frames.saturating_sub(earlier.route_frames),
            pushes_no_receiver: self
                .pushes_no_receiver
                .saturating_sub(earlier.pushes_no_receiver),
            pushes_receiver_full: self
                .pushes_receiver_full
                .saturating_sub(earlier.pushes_receiver_full),
            control_pushes: self.control_pushes.saturating_sub(earlier.control_pushes),
        }
    }

    /// Whether anything was dropped.
    pub fn is_empty(self) -> bool {
        self == Self::default()
    }
}

/// Samples the dropped-frame counters once per catalog read and sorts the
/// route-frame drops into the ones a route ending explains and the rest.
///
/// The SDK does not say which channel a dropped frame was on, so the match
/// is by time: a route frame dropped in a sampling period in which, or right
/// after which, a route ended is taken to be a frame that was still in
/// flight when that route closed. The previous period counts too, because a
/// frame sent just before a route closed can arrive after the next sample.
#[derive(Debug, Clone, Copy)]
pub struct DroppedFrameWatch {
    counts: DroppedFrameCounts,
    route_endings: u64,
    /// Routes that ended in the period before the latest sample.
    endings_last_period: u64,
}

/// One sampling period's dropped frames, sorted by what callosum can say about
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DroppedFrameReport {
    /// Route frames dropped while a route ending explains them: frames still
    /// in flight when callosum or the daemon closed a route.
    pub late_route_frames: u64,
    /// Route frames dropped with no route ending in this period or the one
    /// before it.
    pub unexplained_route_frames: u64,
    /// Routes that ended in this period and the one before it.
    pub route_endings: u64,
    pub pushes_no_receiver: u64,
    pub pushes_receiver_full: u64,
    pub control_pushes: u64,
}

impl DroppedFrameWatch {
    /// Start from the current counters, so drops from before this point are
    /// never reported as new.
    pub fn new(counts: DroppedFrameCounts, route_endings: u64) -> Self {
        Self {
            counts,
            route_endings,
            endings_last_period: 0,
        }
    }

    /// What was dropped since the previous sample.
    pub fn sample(&mut self, counts: DroppedFrameCounts, route_endings: u64) -> DroppedFrameReport {
        let delta = counts.since(self.counts);
        let endings_this_period = route_endings.saturating_sub(self.route_endings);
        let recent_endings = endings_this_period.saturating_add(self.endings_last_period);
        self.counts = counts;
        self.route_endings = route_endings;
        self.endings_last_period = endings_this_period;
        let (late_route_frames, unexplained_route_frames) = if recent_endings > 0 {
            (delta.route_frames, 0)
        } else {
            (0, delta.route_frames)
        };
        DroppedFrameReport {
            late_route_frames,
            unexplained_route_frames,
            route_endings: recent_endings,
            pushes_no_receiver: delta.pushes_no_receiver,
            pushes_receiver_full: delta.pushes_receiver_full,
            control_pushes: delta.control_pushes,
        }
    }
}

/// Whether a daemon control push announces that routes are ending.
///
/// The daemon sends `route.closing` when it starts taking a module's routes
/// down and `route.closed` when it has. Frames still in flight on those
/// routes can reach the SDK after it let them go; this is what lets the
/// dropped-frame report explain them.
fn is_route_ending_notice(op: &str) -> bool {
    matches!(op, "route.closing" | "route.closed")
}

/// One SDK managed route, as callosum keys the class it was opened with:
/// the fields of the route's bind identity that vary per peer route
/// (harness, session) plus its target, scope and target pin. This mirrors the SDK's own
/// managed-route key over the same route, which carries the same fields
/// (plus the process-constant project root) but not the class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteBuildClassKey {
    harness: String,
    session: String,
    target: RouteTarget,
    scope: Option<subc_protocol::scope::ScopeSelector>,
    target_pin: Option<RouteTargetPin>,
}

impl Hash for RouteBuildClassKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.harness.hash(state);
        self.session.hash(state);
        self.target_pin.hash(state);
        std::mem::discriminant(&self.target).hash(state);
        match &self.target {
            RouteTarget::ToolProvider { module_id }
            | RouteTarget::ManagementSurface { module_id } => module_id.hash(state),
            RouteTarget::InternalService {
                module_id,
                service_id,
            } => {
                module_id.hash(state);
                service_id.hash(state);
            }
        }
        self.scope.is_some().hash(state);
        if let Some(scope) = &self.scope {
            std::mem::discriminant(&scope.owner).hash(state);
            if let subc_protocol::Principal::Reserved { module_id } = &scope.owner {
                module_id.hash(state);
            }
            scope.scope_ref.hash(state);
            scope.scope_epoch.hash(state);
            scope.bind_proof.hash(state);
            scope.hold_presence.hash(state);
        }
    }
}

impl RouteBuildClassKey {
    fn new(
        target: &RouteTarget,
        identity: &BindIdentity,
        scope: Option<&subc_protocol::scope::ScopeSelector>,
        target_pin: Option<&RouteTargetPin>,
    ) -> Self {
        Self {
            harness: identity.harness.clone(),
            session: identity.session.clone(),
            target: target.clone(),
            scope: scope.cloned(),
            target_pin: target_pin.cloned(),
        }
    }

    pub(crate) fn for_provider(
        module: &str,
        surface: CallSurfaceKind,
        identity: &BindIdentity,
        scope: Option<&subc_protocol::scope::ScopeSelector>,
        target_pin: Option<&RouteTargetPin>,
    ) -> Self {
        let target = match surface {
            CallSurfaceKind::Tool => RouteTarget::ToolProvider {
                module_id: module.into(),
            },
            CallSurfaceKind::Management => RouteTarget::ManagementSurface {
                module_id: module.into(),
            },
        };
        Self::new(&target, identity, scope, target_pin)
    }

    pub(crate) fn matches_provider(
        &self,
        module: &str,
        surface: CallSurfaceKind,
        identity: &BindIdentity,
        scope: Option<&subc_protocol::scope::ScopeSelector>,
    ) -> bool {
        self.harness == identity.harness
            && self.session == identity.session
            && self.scope.as_ref() == scope
            && match (&self.target, surface) {
                (RouteTarget::ToolProvider { module_id }, CallSurfaceKind::Tool)
                | (RouteTarget::ManagementSurface { module_id }, CallSurfaceKind::Management) => {
                    module_id == module
                }
                _ => false,
            }
    }
}

impl ConsumerDispatchShared {
    /// Reuse our registered module's consumer: vault module-secret access needs
    /// its SDK registration claim, which a raw connection cannot supply.
    pub fn secret_vault(&self) -> Option<Arc<dyn crate::secret_source::vault::Vault>> {
        self.consumer.clone().map(|consumer| {
            Arc::new(crate::secret_source::vault::LiveVault::new(consumer))
                as Arc<dyn crate::secret_source::vault::Vault>
        })
    }
    pub(crate) fn start_route_close(
        &self,
        task: Arc<RouteCloseTask>,
        module: &str,
        surface: CallSurfaceKind,
        identity: &BindIdentity,
        scope: Option<&subc_protocol::scope::ScopeSelector>,
        target_pin: Option<&RouteTargetPin>,
    ) {
        let target = match surface {
            CallSurfaceKind::Tool => RouteTarget::ToolProvider {
                module_id: module.into(),
            },
            CallSurfaceKind::Management => RouteTarget::ManagementSurface {
                module_id: module.into(),
            },
        };
        self.spawn_route_close(
            task,
            target,
            identity.clone(),
            scope.cloned(),
            target_pin.cloned(),
            None,
            CloseRegistration::Tracked,
        );
    }

    fn new_close_task(&self) -> Arc<RouteCloseTask> {
        RouteCloseTask::new(
            self.federated_scopes
                .get()
                .map(|scopes| scopes.close_notifier()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_route_close(
        &self,
        task: Arc<RouteCloseTask>,
        target: RouteTarget,
        identity: BindIdentity,
        scope: Option<subc_protocol::scope::ScopeSelector>,
        target_pin: Option<RouteTargetPin>,
        previous: Option<Arc<RouteCloseTask>>,
        registration: CloseRegistration,
    ) {
        let close = self.route_close_future(
            Arc::clone(&task),
            target,
            identity,
            scope,
            target_pin,
            previous,
            registration,
        );
        task.start(close);
    }

    #[allow(clippy::too_many_arguments)]
    fn route_close_future(
        &self,
        tracked: Arc<RouteCloseTask>,
        target: RouteTarget,
        identity: BindIdentity,
        scope: Option<subc_protocol::scope::ScopeSelector>,
        target_pin: Option<RouteTargetPin>,
        previous: Option<Arc<RouteCloseTask>>,
        registration: CloseRegistration,
    ) -> impl std::future::Future<Output = bool> + Send + 'static {
        self.route_endings
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let consumer = self.consumer.clone();
        let scopes = if matches!(registration, CloseRegistration::Tracked) {
            None
        } else {
            self.federated_scopes.get().cloned()
        };
        #[cfg(test)]
        let pause = self.test_hooks.close_pause.lock().unwrap().take();
        async move {
            if let Some(previous) = previous {
                previous.wait().await;
            }
            if let Some(scopes) = scopes {
                let (module, surface) = match &target {
                    RouteTarget::ToolProvider { module_id } => (module_id, CallSurfaceKind::Tool),
                    RouteTarget::ManagementSurface { module_id } => {
                        (module_id, CallSurfaceKind::Management)
                    }
                    _ => unreachable!("only provider routes are closed here"),
                };
                match registration {
                    CloseRegistration::Rebind => {
                        scopes
                            .note_route_rebound(
                                module,
                                surface,
                                &identity,
                                scope.as_ref(),
                                target_pin.as_ref(),
                                Arc::clone(&tracked),
                            )
                            .await
                    }
                    CloseRegistration::Watch => {
                        if !scopes
                            .begin_watch_close(
                                module,
                                surface,
                                &identity,
                                scope.as_ref(),
                                target_pin.as_ref(),
                                Arc::clone(&tracked),
                            )
                            .await
                        {
                            return false;
                        }
                    }
                    CloseRegistration::Tracked => {}
                }
            }
            #[cfg(test)]
            if let Some(pause) = pause {
                let _ = pause.entered.send(());
                let _ = pause.release.await;
            }
            if let Some(consumer) = consumer {
                let opts = CloseRouteOptions {
                    scope,
                    ..Default::default()
                };
                if let Some(pin) = target_pin {
                    consumer
                        .close_route_with_target_pin(target, identity, pin, opts)
                        .await;
                } else {
                    consumer.close_route(target, identity, opts).await;
                }
            }
            true
        }
    }

    #[cfg(test)]
    pub(crate) fn pause_next_close(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (entered, wait) = tokio::sync::oneshot::channel();
        let (release, blocked) = tokio::sync::oneshot::channel();
        *self.test_hooks.close_pause.lock().unwrap() = Some(CloseTestPause {
            entered,
            release: blocked,
        });
        (wait, release)
    }
    pub(crate) async fn prepare_federated_scope_selector(
        &self,
        peer: Option<fed_core::identity::PublicKey>,
        module: &str,
    ) -> Result<Option<subc_protocol::scope::ScopeSelector>, String> {
        match (peer, self.federated_scopes.get()) {
            (Some(peer), Some(scopes)) => scopes.selector_for_provider(peer, module).await,
            _ => Ok(None),
        }
    }

    /// The SDK cache omits build_class. All callers of the new class wait
    /// for the same independently owned close before reusing that cache key.
    pub(crate) async fn rebind_route_for_build_class(
        &self,
        target: &RouteTarget,
        identity: &BindIdentity,
        scope: Option<&subc_protocol::scope::ScopeSelector>,
        target_pin: Option<&RouteTargetPin>,
    ) {
        let key = RouteBuildClassKey::new(target, identity, scope, target_pin);
        loop {
            let (closing, previous, start) = {
                let mut classes = self
                    .route_build_classes
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                match classes.get_mut(&key) {
                    None => {
                        classes.insert(
                            key.clone(),
                            RouteBuildClassState {
                                class: identity.build_class.clone(),
                                closing: None,
                            },
                        );
                        (None, None, false)
                    }
                    Some(state) if state.class == identity.build_class => {
                        (state.closing.clone(), None, false)
                    }
                    Some(state) => {
                        let closing = self.new_close_task();
                        let previous = state.closing.take();
                        state.class = identity.build_class.clone();
                        state.closing = Some(Arc::clone(&closing));
                        (Some(closing), previous, true)
                    }
                }
            };
            let Some(closing) = closing else {
                return;
            };
            if start {
                self.spawn_route_close(
                    Arc::clone(&closing),
                    target.clone(),
                    identity.clone(),
                    scope.cloned(),
                    target_pin.cloned(),
                    previous,
                    CloseRegistration::Rebind,
                );
            }
            closing.wait().await;
            let current = self
                .route_build_classes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&key)
                .is_some_and(|state| {
                    state.class == identity.build_class
                        && state
                            .closing
                            .as_ref()
                            .is_some_and(|task| Arc::ptr_eq(task, &closing))
                });
            if current {
                return;
            }
        }
    }

    /// Drop the build-class records (whether a route was bound as a release
    /// build) of routes bound under a scope that is no longer live. Each
    /// agent's claim scope gets a fresh reference, and each re-issue of a
    /// device's base scope gets a new epoch, so a record whose scope ended can never be
    /// looked up again; without this the map would grow by one entry per
    /// claim scope for the life of the process. `live` answers whether a
    /// scope reference at an epoch is still current. Unscoped routes instead
    /// lose their build-class record when no open or draining channel uses the bind key.
    pub(crate) fn forget_route_build_classes(&self, live: impl Fn(&str, Option<u64>) -> bool) {
        self.route_build_classes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|key, _| {
                key.scope
                    .as_ref()
                    .is_none_or(|scope| live(&scope.scope_ref, scope.scope_epoch))
            });
    }

    /// Count one call using a bind key until the returned guard drops. When
    /// the last such call ends, a record for a key no route credit holds is
    /// forgotten: a call refused before it bound a route would otherwise
    /// leave a record that no route expiry ever prunes.
    pub(crate) fn use_route_build_class(
        self: &Arc<Self>,
        target: &RouteTarget,
        identity: &BindIdentity,
        scope: Option<&subc_protocol::scope::ScopeSelector>,
        target_pin: Option<&RouteTargetPin>,
    ) -> RouteBuildClassUse {
        let key = RouteBuildClassKey::new(target, identity, scope, target_pin);
        *self
            .route_build_class_users
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(key.clone())
            .or_default() += 1;
        RouteBuildClassUse {
            shared: Arc::downgrade(self),
            key,
        }
    }

    /// Forget a bind's class once no open or draining channel uses its key.
    /// A class change may already be closing that same bind: return its task
    /// so the channel still counts against its route limit until the close
    /// returns and the provider has had time to receive its GOODBYE.
    pub(crate) fn forget_expired_route_build_classes(
        &self,
        expired: HashSet<RouteBuildClassKey>,
        retained: &HashSet<RouteBuildClassKey>,
    ) -> HashMap<RouteBuildClassKey, Arc<RouteCloseTask>> {
        let mut classes = self
            .route_build_classes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let users = self
            .route_build_class_users
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut closing = HashMap::new();
        for key in expired {
            if retained.contains(&key) || users.contains_key(&key) {
                continue;
            }
            match classes.get(&key).and_then(|state| state.closing.as_ref()) {
                Some(task) if !task.is_finished() => {
                    closing.insert(key, Arc::clone(task));
                }
                _ => {
                    classes.remove(&key);
                }
            }
        }
        closing
    }

    #[cfg(test)]
    pub(crate) fn route_build_class_count(&self) -> usize {
        self.route_build_classes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Register a receiver for daemon-originated channel-0 control pushes and
    /// log each one.
    ///
    /// These are the daemon's advisory route-lifecycle notices (`route.closing`,
    /// `route.closed`, and any op added later). Nothing here acts on them --
    /// GOODBYE stays the load-bearing route-death signal by the SDK's own
    /// contract. The reason to register anyway is diagnostic: with no receiver
    /// the SDK discards the push and records only a count, so the log can say
    /// that the daemon announced something about a route's lifetime but not
    /// WHICH announcement, at the moment that distinction matters most --
    /// during a shutdown or reload, when the surrounding log is about to end.
    ///
    /// Registering also moves the drop accounting: a delivered push no longer
    /// increments the dropped-push counter, so a rise in that counter after
    /// this point means this log task fell behind rather than that nobody was
    /// listening.
    ///
    /// The capacity is small on purpose. These notices are rare, and a deep
    /// buffer would let a burst sit unlogged; overflow is counted by the SDK
    /// and surfaces through the existing dropped-frame report.
    pub fn spawn_control_push_logger(self: &Arc<Self>) {
        let Some(consumer) = self.consumer() else {
            return;
        };
        let mut pushes = consumer.control_pushes(16);
        let route_endings = Arc::clone(&self.route_endings);
        tokio::spawn(async move {
            while let Some(push) = pushes.recv().await {
                if is_route_ending_notice(&push.op) {
                    route_endings.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                // `drained` covers every caller's requests, and `abandoned`
                // covers only unanswered route binds, so neither attributes a
                // loss to callosum. A request cut on our route is reported at
                // its call site; keep the daemon's full account here as context.
                tracing::info!(target: "subc", operation = %push.op, detail = %push.body,
                    "daemon control push");
            }
        });
    }

    /// How many route endings callosum knows about so far: watch routes it
    /// closed itself, and the daemon's route-closing notices. Cumulative; the
    /// dropped-frame report compares samples.
    pub fn route_endings(&self) -> u64 {
        self.route_endings
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Sample the SDK's dropped-frame counters.
    ///
    /// Returns zeros when there is no consumer, which is the test build only:
    /// a disconnected dispatch has received no frames, so zero is the true
    /// count rather than a stand-in for "unknown".
    pub fn dropped_frame_counts(&self) -> DroppedFrameCounts {
        let Some(consumer) = self.consumer() else {
            return DroppedFrameCounts::default();
        };
        DroppedFrameCounts {
            route_frames: consumer.dropped_route_frames(),
            pushes_no_receiver: consumer.pushes_dropped_no_receiver(),
            pushes_receiver_full: consumer.pushes_dropped_receiver_full(),
            control_pushes: consumer.control_pushes_dropped(),
        }
    }

    /// Follow daemon catalog changes on the shared consumer connection.
    pub(crate) async fn catalog_watch(
        &self,
    ) -> Result<subc_client_rs::CatalogSubscription, String> {
        let consumer = self.consumer().ok_or(CONSUMER_NOT_CONNECTED)?;
        consumer
            .catalog_watch()
            .await
            .map_err(|error| error.to_string())
    }

    /// Open an admitted org route through the SDK's unmanaged one-shot API.
    ///
    /// This deliberately has no cache or retry wrapper: if the route drops,
    /// the caller must repeat admission and supply a fresh package.
    ///
    /// Only [`PeerDispatch::open_route_with_admission_facts`] calls this, and
    /// nothing in production calls that yet, on purpose: both serve the
    /// organization-account routes (calls admitted on an account's grant
    /// rather than a pairing), which are built but deliberately not wired up.
    /// They are kept for when those routes are switched on.
    pub async fn open_route_with_admission_facts(
        &self,
        target: RouteTarget,
        identity: BindIdentity,
        facts: serde_json::Value,
    ) -> Result<RouteHandle, CallError> {
        let Some(consumer) = self.consumer() else {
            return Err(CallError::NotSent(Box::new(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                CONSUMER_NOT_CONNECTED,
            ))));
        };
        consumer
            .open_route_with_admission_facts(target, identity, facts)
            .await
    }

    pub async fn connect(
        connection_file_path: &Path,
    ) -> Result<Arc<Self>, subc_client_rs::ConsumerError> {
        let consumer =
            SubcConsumer::connect(connection_file_path, ConsumerOptions::default()).await?;
        Ok(Arc::new(Self {
            target_pins: Default::default(),
            catalog_refresh_requested: tokio::sync::Notify::new(),
            consumer: Some(Arc::new(consumer)),
            remote_provider_registrations: Default::default(),
            #[cfg(test)]
            test_hooks: DispatchTestHooks::default(),
            route_endings: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            route_build_classes: std::sync::Mutex::new(HashMap::new()),
            route_build_class_users: std::sync::Mutex::new(HashMap::new()),
            federated_scopes: Default::default(),
            consent_keys: Default::default(),
            presence: Default::default(),
        }))
    }

    /// Probe before accepting calls. A daemon with no advertised pin support
    /// must never receive a pinned open, even if its catalog carries a spawn.
    /// Returns whether the daemon answered. Without an answer calls go out
    /// unpinned until [`Self::retry_target_pins`] gets one.
    pub async fn initialize_target_pins(&self, catalog: &CatalogClient) -> bool {
        const CAPABILITY: &str = ROUTE_OPEN_EXPECT_TARGET_CAPABILITY;
        let supported = match catalog
            .server_capabilities_with_connector(CONTROL_TIMEOUT, catalog.connect())
            .await
        {
            Ok(capabilities) => capabilities.iter().any(|cap| cap == CAPABILITY),
            Err(error) => {
                tracing::warn!(target: "subc", %error, capability = CAPABILITY,
                    "could not confirm daemon target pin support; forwarding unary calls with a ledger and watch opens unpinned until it answers");
                return false;
            }
        };
        if !supported {
            tracing::warn!(target: "subc", capability = CAPABILITY,
                "daemon does not advertise target pins; forwarding unary calls with a ledger and watch opens unpinned");
        }
        self.target_pins
            .store(supported, std::sync::atomic::Ordering::Release);
        true
    }

    /// Ask again, with a backoff, until the daemon answers. A daemon that was
    /// too busy at startup would otherwise leave every call unpinned until
    /// Connected Devices restarts.
    pub async fn retry_target_pins(&self, catalog: &CatalogClient) {
        const FIRST_RETRY: Duration = Duration::from_secs(1);
        const MAX_RETRY: Duration = Duration::from_secs(60);
        let mut delay = FIRST_RETRY;
        loop {
            tokio::time::sleep(delay).await;
            if self.initialize_target_pins(catalog).await {
                return;
            }
            delay = (delay * 2).min(MAX_RETRY);
        }
    }

    pub(crate) fn supports_target_pins(&self) -> bool {
        self.target_pins.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Install the service that answers phones' consent-key operations.
    /// Installing twice keeps the first.
    pub fn install_consent_keys(&self, keys: Arc<crate::consent_key::ConsentKeys>) {
        let _ = self.consent_keys.set(keys);
    }

    pub(crate) fn install_presence(&self, presence: Arc<crate::presence::PresenceRegistry>) {
        let _ = self.presence.set(presence);
    }

    /// The local phone presence service, available once the peer runtime starts.
    pub fn presence(&self) -> Option<&Arc<crate::presence::PresenceRegistry>> {
        self.presence.get()
    }

    /// The live consumer, or `None` for the test build's disconnected
    /// dispatch. A `None` here means nothing was sent, so each caller answers
    /// it with its own "not sent" result.
    fn consumer(&self) -> Option<&SubcConsumer> {
        self.consumer.as_deref()
    }

    /// Share the authenticated local consumer with credential-maintaining clients.
    pub fn bus_consumer(&self) -> Option<Arc<SubcConsumer>> {
        self.consumer.clone()
    }
}

/// The message of every "not sent" answer given for a missing consumer.
const CONSUMER_NOT_CONNECTED: &str = "the subc consumer is not connected";

/// Test-only controls over [`PeerDispatch::call`]: a record of each dispatch
/// and its identity, an optional gate that holds dispatches until the test
/// releases them, and an optional scripted outcome returned in place of a
/// real call or a shorter deadline for the SDK call.
#[cfg(test)]
#[derive(Default)]
struct DispatchTestHooks {
    close_pause: std::sync::Mutex<Option<CloseTestPause>>,
    dispatched_calls: std::sync::atomic::AtomicUsize,
    cancel_calls: std::sync::atomic::AtomicUsize,
    dispatched_identities: std::sync::Mutex<Vec<BindIdentity>>,
    dispatched_bodies: std::sync::Mutex<Vec<(Vec<u8>, bool)>>,
    scripted_outcome: std::sync::Mutex<Option<DispatchOutcome>>,
    dispatch_gate: std::sync::Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    call_timeout: std::sync::Mutex<Option<Duration>>,
}

#[cfg(test)]
struct CloseTestPause {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(test)]
impl DispatchTestHooks {
    fn stands_for_the_module(&self) -> bool {
        self.scripted_outcome
            .lock()
            .expect("scripted dispatch lock poisoned")
            .is_some()
    }

    /// Record one dispatch, wait at the gate if one is set, and return the
    /// scripted outcome if one is set.
    async fn before_dispatch(
        &self,
        identity: &BindIdentity,
        body: &[u8],
        framed: bool,
    ) -> Option<DispatchOutcome> {
        self.dispatched_bodies
            .lock()
            .unwrap()
            .push((body.to_vec(), framed));
        self.dispatched_identities
            .lock()
            .unwrap()
            .push(identity.clone());
        self.dispatched_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let gate = self
            .dispatch_gate
            .lock()
            .expect("dispatch gate lock poisoned")
            .clone();
        if let Some(gate) = gate {
            let permit = gate.acquire().await.expect("dispatch gate closed");
            permit.forget();
        }
        self.scripted_outcome
            .lock()
            .expect("scripted dispatch lock poisoned")
            .clone()
    }
}

#[cfg(test)]
impl ConsumerDispatchShared {
    pub(crate) fn enable_scripted_target_pins(&self) {
        self.target_pins
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn disconnected() -> Arc<Self> {
        Arc::new(Self {
            target_pins: Default::default(),
            catalog_refresh_requested: tokio::sync::Notify::new(),
            consumer: None,
            remote_provider_registrations: Default::default(),
            test_hooks: DispatchTestHooks::default(),
            route_endings: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            route_build_classes: std::sync::Mutex::new(HashMap::new()),
            route_build_class_users: std::sync::Mutex::new(HashMap::new()),
            federated_scopes: Default::default(),
            consent_keys: Default::default(),
            presence: Default::default(),
        })
    }

    pub(crate) fn set_scripted_outcome(&self, outcome: DispatchOutcome) {
        *self
            .test_hooks
            .scripted_outcome
            .lock()
            .expect("scripted dispatch lock poisoned") = Some(outcome);
    }

    pub(crate) fn gate_dispatches(&self) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        *self
            .test_hooks
            .dispatch_gate
            .lock()
            .expect("dispatch gate lock poisoned") = Some(Arc::clone(&gate));
        gate
    }

    pub(crate) fn dispatched_calls(&self) -> usize {
        self.test_hooks
            .dispatched_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn dispatched_bodies(&self) -> Vec<(Vec<u8>, bool)> {
        self.test_hooks.dispatched_bodies.lock().unwrap().clone()
    }

    pub(crate) fn cancel_calls(&self) -> usize {
        self.test_hooks
            .cancel_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn dispatched_identities(&self) -> Vec<BindIdentity> {
        self.test_hooks
            .dispatched_identities
            .lock()
            .unwrap()
            .clone()
    }
}

impl PeerDispatch {
    #[cfg(test)]
    pub fn new(inner: Arc<ConsumerDispatchShared>, identity: BindIdentity) -> Self {
        Self::with_identity_provider(inner, Arc::new(move || identity.clone()))
    }

    /// Exercise SDK retry exhaustion before the forwarder's dispatch time limit.
    #[cfg(test)]
    pub(crate) fn set_call_timeout(&self, timeout: Duration) {
        *self.inner.test_hooks.call_timeout.lock().unwrap() = Some(timeout);
    }

    pub(crate) fn with_identity_provider(
        inner: Arc<ConsumerDispatchShared>,
        identity: Arc<dyn Fn() -> BindIdentity + Send + Sync>,
    ) -> Self {
        Self {
            inner,
            identity,
            pending_cancels: Arc::default(),
            federated_peer: None,
            pairing_counter: None,
            approver_offer_session: None,
            peer_name: String::new(),
            own_declared_operations: None,
            release_proof: None,
            batch_offers: None,
            before_send: None,
        }
    }

    pub(crate) fn with_federated_peer(mut self, peer: fed_core::identity::PublicKey) -> Self {
        self.federated_peer = Some(peer);
        self
    }

    pub(crate) fn with_peer_name(mut self, name: &str) -> Self {
        self.peer_name = name.to_string();
        self
    }

    pub(crate) fn with_pairing_counter(mut self, counter: Option<u64>) -> Self {
        self.pairing_counter = counter;
        self
    }

    pub(crate) fn with_approver_offer_session(
        mut self,
        session: tokio_util::sync::CancellationToken,
    ) -> Self {
        self.approver_offer_session = Some(session);
        self
    }

    pub(crate) fn with_own_declared_operations(
        mut self,
        operations: crate::runtime::declared_operations::OwnDeclaredOperations,
    ) -> Self {
        self.own_declared_operations = Some(operations);
        self
    }

    pub(crate) fn with_release_proof(mut self, proof: &Arc<crate::runtime::ReleaseProof>) -> Self {
        self.release_proof = Some(Arc::clone(proof));
        self
    }

    /// Ask `allowed` once more when the call has its turn and its route, right
    /// before it is handed over, with no wait in between. If it says no, the
    /// call ends as `NotExposed` and nothing was sent. If it was never asked,
    /// the call never got that far.
    pub(crate) fn with_send_check(
        mut self,
        allowed: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        self.before_send = Some(Arc::new(allowed));
        self
    }

    fn may_send(&self) -> bool {
        self.before_send.as_ref().is_none_or(|allowed| allowed())
    }

    fn proof_level(&self) -> crate::runtime::ProofLevel {
        self.release_proof
            .as_ref()
            .map_or_else(Default::default, |proof| proof.level())
    }

    pub(crate) fn with_batch_offers(
        mut self,
        offers: Option<crate::remote_pairing_batch::PeerOffers>,
    ) -> Self {
        self.batch_offers = offers;
        self
    }

    /// Answer an admitted phone consent-key call in callosum itself; it is
    /// never forwarded to the daemon.
    async fn serve_consent_key_call(&self, body: &[u8], framed: bool) -> DispatchOutcome {
        let (Some(peer), Some(keys)) = (self.federated_peer, self.inner.consent_keys.get()) else {
            return DispatchOutcome::NotDispatched(
                "consent key service is not installed".to_string(),
                None,
            );
        };
        if framed {
            return DispatchOutcome::NotExposed;
        }
        let notices = Arc::new(crate::config_consent::ManagementService::new(
            Arc::clone(&self.inner) as Arc<dyn LocalManagementCall>,
            crate::notice::AGENT_COORDINATION,
        ));
        keys.serve_with_offer_session(
            peer,
            self.pairing_counter,
            &self.peer_name,
            body,
            notices,
            self.inner.presence(),
            self.approver_offer_session.as_ref(),
        )
        .await
    }

    async fn prepare_federated_scope_selector(
        &self,
        module: &str,
    ) -> Result<Option<subc_protocol::scope::ScopeSelector>, String> {
        self.inner
            .prepare_federated_scope_selector(self.federated_peer, module)
            .await
    }

    /// The provider registration a placement for `module` is made against:
    /// `None` when this dispatch has no peer scopes, so nothing is checked.
    fn current_provider_registration(
        &self,
        module: &str,
    ) -> Option<Option<FederatedProviderRegistration>> {
        self.federated_peer?;
        self.inner
            .federated_scopes
            .get()
            .and_then(|scopes| scopes.provider_registration(module).ok())
    }

    /// Bind one admitted route. The returned handle is permanently tied to the
    /// current subc connection and is never put through the managed cache.
    ///
    /// Kept for the organization-account routes, which are deliberately not
    /// wired up yet; nothing in production calls this.
    pub async fn open_route_with_admission_facts(
        &self,
        target: RouteTarget,
        facts: serde_json::Value,
    ) -> Result<RouteHandle, CallError> {
        self.inner
            .open_route_with_admission_facts(target, (self.identity)(), facts)
            .await
    }
}

/// A call to another LOCAL module's management operation, made as this module.
///
/// The caller's principal is not chosen here. The SDK proves to the daemon that the
/// connection comes from the process that the daemon started as this module: with a
/// claim from the registration channel, or, where the daemon gives none, with the
/// launch nonce. The daemon then stamps the routes as `reserved:<module id>`. A
/// process started without either, for example by hand, is an anonymous direct
/// caller, and a grant-scoped operation then refuses it.
#[async_trait::async_trait]
pub trait LocalManagementCall: Send + Sync {
    /// Send `body` to `module_id`'s management surface and return the
    /// response body, or why there is none.
    async fn call_management(
        &self,
        module_id: &str,
        body: Vec<u8>,
        deadline: Duration,
    ) -> Result<Vec<u8>, String>;

    /// Keep a module or daemon's error code separate from its display message.
    /// A code such as `scope_ended` tells the caller that its target scope is
    /// no longer live; the display message is not a machine-readable protocol.
    /// A transport exposing only text leaves the code unknown.
    async fn call_management_with_error(
        &self,
        module_id: &str,
        body: Vec<u8>,
        deadline: Duration,
    ) -> Result<Vec<u8>, LocalManagementCallError> {
        self.call_management(module_id, body, deadline)
            .await
            .map_err(|message| LocalManagementCallError {
                code: None,
                message,
            })
    }
}

#[derive(Debug)]
pub struct LocalManagementCallError {
    pub code: Option<String>,
    pub message: String,
}

impl From<subc_client_rs::CallError> for LocalManagementCallError {
    fn from(error: subc_client_rs::CallError) -> Self {
        Self {
            code: error.code().map(str::to_owned),
            message: error.to_string(),
        }
    }
}

#[cfg(test)]
mod management_call_error_tests {
    use super::*;

    #[test]
    fn management_call_error_preserves_terminal_code_without_parsing_message() {
        let error = subc_client_rs::CallError::Module(subc_protocol::ErrorBody::new(
            "scope_ended",
            "epoch is no longer live",
        ));
        let display = error.to_string();
        let classified = LocalManagementCallError::from(error);
        assert_eq!(classified.code.as_deref(), Some("scope_ended"));
        assert_eq!(classified.message, display);
    }
}

/// A held vault request on the same consumer and principal as local reads.
#[async_trait::async_trait]
pub(crate) trait LocalVaultWatch: LocalManagementCall {
    async fn subscribe_own_key_watch(&self) -> Result<Box<dyn VaultWatch>, String>;
}

#[derive(Debug)]
pub(crate) enum VaultWatchEnd {
    Closed,
    UnknownMethod,
    RouteLost(String),
    Refused(String),
}

#[async_trait::async_trait]
pub(crate) trait VaultWatch: Send {
    async fn next(&mut self) -> Option<Vec<u8>>;
    async fn closed(&mut self) -> VaultWatchEnd;
}

#[async_trait::async_trait]
impl VaultWatch for subc_client_rs::Subscription {
    async fn next(&mut self) -> Option<Vec<u8>> {
        self.events().recv().await
    }

    async fn closed(&mut self) -> VaultWatchEnd {
        match self.closed().await {
            Ok(()) => VaultWatchEnd::Closed,
            Err(error) if error.code() == Some("unknown_method") => VaultWatchEnd::UnknownMethod,
            Err(error) if error.code() == Some("not_found") => {
                VaultWatchEnd::Refused(error.to_string())
            }
            Err(error) => VaultWatchEnd::RouteLost(error.to_string()),
        }
    }
}

#[async_trait::async_trait]
impl crate::subscription::ModuleWatch for subc_client_rs::Subscription {
    fn unsubscribe(&mut self) {
        // Best effort: the SDK sends a Cancel frame for the held request, and
        // a stale connection has nothing left to cancel.
        let _ = subc_client_rs::Subscription::unsubscribe(self);
    }

    async fn next(&mut self) -> Option<Vec<u8>> {
        self.events().recv().await
    }

    async fn closed(&mut self) -> crate::subscription::ModuleWatchEnd {
        module_watch_end(subc_client_rs::Subscription::closed(self).await)
    }
}

/// How a held module subscription ended, from the SDK's terminal result.
///
/// This SDK never resubscribes on its own: a daemon or module reconnect
/// rejects the subscription, and that rejection arrives here as a route or
/// connection error, which is `Lost`.
fn module_watch_end(closed: Result<(), CallError>) -> crate::subscription::ModuleWatchEnd {
    use crate::subscription::ModuleWatchEnd;
    match closed {
        Ok(()) => ModuleWatchEnd::Completed,
        Err(CallError::Module(body)) => ModuleWatchEnd::ModuleError(
            serde_json::to_vec(&body).expect("ErrorBody serialization cannot fail"),
        ),
        // The SDK's own event buffer for this subscription filled before
        // callosum took the events: callosum fell behind the module, which
        // ends the subscription the same way as its relay queue overflowing.
        Err(CallError::SubscriptionBackpressure(_)) => ModuleWatchEnd::Backpressure,
        Err(error) => ModuleWatchEnd::Lost(error.to_string()),
    }
}

impl ConsumerDispatchShared {
    pub(crate) async fn call_fleet_guard(
        &self,
        module: &str,
        pin: RouteTargetPin,
        body: Vec<u8>,
        deadline: Duration,
    ) -> Result<Vec<u8>, CallError> {
        let consumer = self.consumer().ok_or_else(|| {
            CallError::NotSent(Box::new(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                CONSUMER_NOT_CONNECTED,
            )))
        })?;
        consumer
            .call_with_target_pin(
                RouteTarget::ManagementSurface {
                    module_id: module.into(),
                },
                fleet_guard_bind_identity(module),
                pin,
                body,
                CallOptions {
                    timeout: deadline,
                    route_retry_deadline: deadline,
                    ..CallOptions::default()
                },
            )
            .await
            .inspect_err(|error| self.refresh_catalog_if_target_changed(error))
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_forward_route(
        &self,
        consumer: &SubcConsumer,
        target: RouteTarget,
        identity: BindIdentity,
        opts: CallOptions,
        target_pin: Option<RouteTargetPin>,
        fence: Option<crate::runtime::SessionFence<'_>>,
    ) -> Result<RouteHandle, (String, Option<HostRefusalHint>)> {
        if fence.is_some_and(|fence| !fence.permits(&identity)) {
            return Err((
                "the current peer identity does not match the declaration grant".into(),
                None,
            ));
        }
        let opened = if let Some(pin) = target_pin {
            consumer
                .open_route_with_target_pin(target, identity, pin, opts)
                .await
        } else {
            match opts.scope.clone() {
                Some(scope) => {
                    consumer
                        .open_route_scoped(target, identity, scope, opts)
                        .await
                }
                None => consumer.open_route(target, identity, opts).await,
            }
        }
        .map_err(|error| {
            self.refresh_catalog_if_target_changed(&error);
            let hint = error.route_open_refusal().and_then(host_refusal_hint);
            (error.to_string(), hint)
        })?;
        if fence.is_some_and(|fence| {
            !consumer
                .route_target(&opened)
                .is_some_and(|target| fence.matches(&target))
        }) {
            self.catalog_refresh_requested.notify_one();
            return Err((
                "declared operation target changed; refreshing the catalog".into(),
                None,
            ));
        }
        Ok(opened)
    }

    fn refresh_catalog_if_target_changed(&self, error: &CallError) {
        if matches!(error, CallError::NotSent(_))
            && error.code() == Some(subc_protocol::error_codes::TARGET_CHANGED)
        {
            self.catalog_refresh_requested.notify_one();
        }
    }

    /// Open a held subscription on a module's management surface for a
    /// peer's watch route. `request` is the complete `{method, params}` body.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn subscribe_management(
        &self,
        module_id: &str,
        identity: BindIdentity,
        request: Vec<u8>,
        scope: Option<subc_protocol::scope::ScopeSelector>,
        target_pin: Option<RouteTargetPin>,
        fence: Option<crate::runtime::SessionFence<'_>>,
        cancelled: &tokio_util::sync::CancellationToken,
        timings: &mut PeerDispatchTimings,
    ) -> Result<Box<dyn crate::subscription::ModuleWatch>, String> {
        let target = RouteTarget::ManagementSurface {
            module_id: module_id.to_string(),
        };
        // Like a forwarded call, a new watch must not travel on a route
        // bound under the other class.
        let rebound = cancelled
            .run_until_cancelled(timings.measure(
                PeerDispatchStage::Rebind,
                self.rebind_route_for_build_class(
                    &target,
                    &identity,
                    scope.as_ref(),
                    target_pin.as_ref(),
                ),
            ))
            .await;
        if rebound.is_none() || cancelled.is_cancelled() {
            return Err(crate::subscription::FED_CANCELLED.to_string());
        }
        let Some(consumer) = self.consumer() else {
            return Err(CONSUMER_NOT_CONNECTED.to_string());
        };
        // Once the SDK has the request, collect the watch even on cancellation
        // so the relay can unsubscribe it rather than lose the handle.
        let subscription = timings
            .measure(PeerDispatchStage::Call, async {
                let mut opts = subc_client_rs::SubscribeOptions {
                    scope,
                    event_buffer: crate::subscription::MODULE_EVENT_BUFFER,
                    ..subc_client_rs::SubscribeOptions::default()
                };
                if fence.is_some() || target_pin.is_some() {
                    let route = self
                        .open_forward_route(
                            consumer,
                            target,
                            identity,
                            CallOptions {
                                scope: opts.scope.take(),
                                timeout: opts.route_open_timeout,
                                ..CallOptions::default()
                            },
                            target_pin,
                            fence,
                        )
                        .await
                        .map_err(|(reason, _)| reason)?;
                    consumer
                        .subscribe_route(&route, request, opts)
                        .await
                        .map_err(|error| error.to_string())
                } else {
                    consumer
                        .subscribe(target, identity, request, opts)
                        .await
                        .map_err(|error| error.to_string())
                }
            })
            .await?;
        Ok(Box::new(subscription))
    }

    /// Close an idle watch route without lending ownership of the close to its waiter.
    pub(crate) async fn close_management_route(
        &self,
        module_id: &str,
        identity: BindIdentity,
        scope: Option<subc_protocol::scope::ScopeSelector>,
        target_pin: Option<RouteTargetPin>,
    ) -> bool {
        let closing = self.new_close_task();
        self.spawn_route_close(
            Arc::clone(&closing),
            RouteTarget::ManagementSurface {
                module_id: module_id.into(),
            },
            identity,
            scope,
            target_pin,
            None,
            CloseRegistration::Watch,
        );
        closing.wait().await.closed
    }
}

fn own_key_bind_identity() -> BindIdentity {
    BindIdentity::new(
        "callosum-self".to_string(),
        "callosum-own-key-record".to_string(),
    )
}

/// The route on which a guard gets fleet records. The vault serves Callosum only
/// on the harness of this computer's own rights and answers any other name with
/// `not_found`. Every other guard sees a name that carries no rights.
fn fleet_guard_bind_identity(module: &str) -> BindIdentity {
    let harness = if module == VAULT_MODULE_ID {
        own_key_bind_identity().harness
    } else {
        "callosum-fleet".to_string()
    };
    BindIdentity::new(harness, "callosum-fleet-guard".to_string())
}

#[async_trait::async_trait]
impl LocalVaultWatch for ConsumerDispatchShared {
    async fn subscribe_own_key_watch(&self) -> Result<Box<dyn VaultWatch>, String> {
        let Some(consumer) = self.consumer() else {
            return Err(CONSUMER_NOT_CONNECTED.to_string());
        };
        let subscription = consumer
            .subscribe(
                RouteTarget::ManagementSurface {
                    module_id: VAULT_MODULE_ID.to_string(),
                },
                own_key_bind_identity(),
                serde_json::to_vec(&serde_json::json!({
                    "method": "auth.watch_scoped", "params": {}
                }))
                .expect("vault request serialization cannot fail"),
                subc_client_rs::SubscribeOptions {
                    route_open_timeout: VAULT_CALL_DEADLINE,
                    route_retry_deadline: VAULT_CALL_DEADLINE,
                    ..Default::default()
                },
            )
            .await
            .map_err(|error| error.to_string())?;
        Ok(Box::new(subscription))
    }
}

/// If a watch ends before any notice, read the scoped list once to learn why.
/// The SDK discards terminal Response bodies, so a vault enrollment refusal
/// looks like a clean stream end. The list uses the same principal and scope
/// and reports that refusal instead of blindly opening another watch.
pub(crate) async fn confirm_vault_watch(
    vault: &dyn LocalManagementCall,
) -> Result<(), VaultWatchEnd> {
    let log = VaultCallLog::new(VaultOperation::CredentialListScoped);
    let response = vault
        .call_management_with_error(
            VAULT_MODULE_ID,
            serde_json::to_vec(&serde_json::json!({
                "method": "credential.list_scoped", "params": {}
            }))
            .expect("vault request serialization cannot fail"),
            VAULT_CALL_DEADLINE,
        )
        .await
        .map_err(|error| {
            log.failure("call_failed", vault_error_code(error.code.as_deref()));
            VaultWatchEnd::RouteLost(error.message)
        })?;
    let response: serde_json::Value = serde_json::from_slice(&response).map_err(|error| {
        log.failure("invalid_response", "invalid_json");
        VaultWatchEnd::Refused(error.to_string())
    })?;
    let result = response
        .get("result")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            log.failure("invalid_response", "missing_result");
            VaultWatchEnd::Refused(
                "credential.list_scoped answered without a result object".to_string(),
            )
        })?;
    if let Some(error) = result.get("error") {
        log.failure("refused", vault_refusal_category(error));
        return Err(VaultWatchEnd::Refused(format!(
            "credential.list_scoped refused: {error}"
        )));
    }
    if !result
        .get("credentials")
        .is_some_and(serde_json::Value::is_array)
    {
        log.failure("invalid_response", "missing_credentials");
        return Err(VaultWatchEnd::Refused(
            "credential.list_scoped answered without credentials".to_string(),
        ));
    }
    Ok(())
}

#[async_trait::async_trait]
impl LocalManagementCall for ConsumerDispatchShared {
    async fn call_management(
        &self,
        module_id: &str,
        body: Vec<u8>,
        deadline: Duration,
    ) -> Result<Vec<u8>, String> {
        self.call_management_with_error(module_id, body, deadline)
            .await
            .map_err(|error| error.message)
    }

    async fn call_management_with_error(
        &self,
        module_id: &str,
        body: Vec<u8>,
        deadline: Duration,
    ) -> Result<Vec<u8>, LocalManagementCallError> {
        let Some(consumer) = self.consumer() else {
            return Err(LocalManagementCallError {
                code: None,
                message: CONSUMER_NOT_CONNECTED.to_string(),
            });
        };
        let target = RouteTarget::ManagementSurface {
            module_id: module_id.to_string(),
        };
        // The bind identity describes the calling session, not the principal;
        // see the trait for where the principal comes from.
        let identity = own_key_bind_identity();
        // Both bounds are the caller's deadline: an absent module must fail
        // this read quickly rather than hold it in route-open retries.
        let opts = CallOptions {
            timeout: deadline,
            route_retry_deadline: deadline,
            ..CallOptions::default()
        };
        consumer
            .call(target, identity, body, opts)
            .await
            .map_err(LocalManagementCallError::from)
    }
}

/// The module id of the vault (claustrum) on this machine.
pub const VAULT_MODULE_ID: &str = "claustrum";
/// The vault credential holding this machine's message-signing key. It has
/// no host part: each machine has its own vault.
pub const MSGSIG_CREDENTIAL_ID: &str = "signing:msgsig";
pub const VAULT_TRANSFER_CREDENTIAL_ID: &str = "kem:vault-transfer:1";
pub const FLEET_EPOCH_WRAP_CREDENTIAL_ID: &str = "kem:fleet-epoch-wrap:1";
pub const FLEET_RECORD_CREDENTIAL_ID: &str = "signing:fleet-record:1";
pub const BUS_SEAL_CREDENTIAL_ID: &str = "kem:bus-seal:1";
/// How long one vault operation may take before the read gives up.
pub const VAULT_CALL_DEADLINE: Duration = Duration::from_secs(5);

/// Read this machine's message-signing public key and its vault version from
/// claustrum: `credential.public_key` for the public half and
/// `credential.status` for the credential's `record_version`.
///
/// The status is read before and after the key, and the pair is returned only
/// when both reads agree, so a key rotated between the two calls is never
/// announced under the other key's version. A disagreement is retried once;
/// a second one fails the read, and the next refresh tries again.
pub async fn read_own_msgsig_key(vault: &dyn LocalManagementCall) -> Result<(String, u64), String> {
    read_own_public_key_for_refresh(vault, MSGSIG_CREDENTIAL_ID)
        .await
        .map_err(OwnKeyReadError::into_reason)
}

/// Why reading one of this machine's own public keys failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnKeyReadError {
    /// The vault answered that it holds no such credential.
    NotFound(String),
    /// Any other failure: the vault is unreachable, refused for another
    /// reason, or answered something that can't be announced.
    Failed(String),
}

impl OwnKeyReadError {
    pub(crate) fn into_reason(self) -> String {
        match self {
            Self::NotFound(reason) | Self::Failed(reason) => reason,
        }
    }
}

impl From<String> for OwnKeyReadError {
    fn from(reason: String) -> Self {
        Self::Failed(reason)
    }
}

pub(crate) async fn read_own_public_key(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
) -> Result<(String, u64), OwnKeyReadError> {
    read_versioned_vault_key(vault, credential_id, false).await
}

pub(crate) async fn read_own_public_key_for_refresh(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
) -> Result<(String, u64), OwnKeyReadError> {
    read_versioned_vault_key(vault, credential_id, true).await
}

async fn read_versioned_vault_key(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
    throttle: bool,
) -> Result<(String, u64), OwnKeyReadError> {
    let log = VaultCallLog::with_throttle(VaultOperation::CredentialRead, throttle);
    for _ in 0..2 {
        let before = vault_record_version(vault, credential_id, throttle).await?;
        let public = vault_public_key(vault, credential_id, throttle).await?;
        let after = vault_record_version(vault, credential_id, throttle).await?;
        if before == after {
            return Ok((public, after));
        }
    }
    log.failure("inconsistent_read", "rotated_during_read");
    Err(OwnKeyReadError::Failed(format!(
        "{credential_id} was rotated while it was being read, twice"
    )))
}

/// One vault management operation, returning its `result` object. The vault
/// answers every route reply as `{"result": ...}`, and reports an operation
/// refusal inside it as `{"error": {"code": ..., "class": ...}}`. A refusal
/// with code `not_found` is [`OwnKeyReadError::NotFound`].
async fn vault_operation(
    vault: &dyn LocalManagementCall,
    log: &VaultCallLog,
    credential_id: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, OwnKeyReadError> {
    let method = log.operation();
    let body = serde_json::to_vec(&serde_json::json!({
        "method": method,
        "params": { "credential_id": credential_id },
    }))
    .expect("vault request serialization cannot fail");
    let response = vault
        .call_management_with_error(VAULT_MODULE_ID, body, VAULT_CALL_DEADLINE)
        .await
        .map_err(|error| {
            log.failure("call_failed", vault_error_code(error.code.as_deref()));
            format!("{method} failed: {}", error.message)
        })?;
    let response: serde_json::Value = serde_json::from_slice(&response).map_err(|error| {
        log.failure("invalid_response", "invalid_json");
        format!("{method} answered with undecodable JSON: {error}")
    })?;
    let result = response
        .get("result")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            log.failure("invalid_response", "missing_result");
            format!("{method} answered without a result object")
        })?;
    if let Some(error) = result.get("error") {
        log.failure("refused", vault_refusal_category(error));
        let code = error
            .get("code")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<no code>");
        let reason = format!("{method} refused {credential_id}: {code}");
        return Err(if code == "not_found" {
            OwnKeyReadError::NotFound(reason)
        } else {
            OwnKeyReadError::Failed(reason)
        });
    }
    Ok(result.clone())
}

/// The credential's `record_version`: an unsigned integer that fits the
/// wire's bound of 2^63-1. Anything else (absent, as the vault answers for a
/// credential it will not describe to this caller, negative, fractional, a
/// string) is refused rather than announced.
async fn vault_record_version(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
    throttle: bool,
) -> Result<u64, OwnKeyReadError> {
    let log = VaultCallLog::with_throttle(VaultOperation::CredentialStatus, throttle);
    let status = vault_operation(vault, &log, credential_id).await?;
    let Some(version) = status.get("record_version") else {
        let reason = format!(
            "credential.status names no record_version for {credential_id}: the \
             credential is missing or this module holds no read grant on it"
        );
        // The vault answers a credential it does not hold with a status whose
        // `last_error_code` is `not_found`, not with a refusal. It answers a
        // credential this module may not read the same way, so the two can't
        // be told apart here.
        let code = status
            .get("last_error_code")
            .and_then(serde_json::Value::as_str);
        log.failure("missing_record_version", vault_error_code(code));
        return Err(if code == Some("not_found") {
            OwnKeyReadError::NotFound(reason)
        } else {
            OwnKeyReadError::Failed(reason)
        });
    };
    version
        .as_u64()
        .filter(|version| i64::try_from(*version).is_ok())
        .ok_or_else(|| {
            log.failure("invalid_response", "invalid_record_version");
            OwnKeyReadError::Failed(format!(
                "credential.status record_version {version} is not an unsigned integer within 2^63-1"
            ))
        })
}

async fn vault_public_key(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
    throttle: bool,
) -> Result<String, OwnKeyReadError> {
    let log = VaultCallLog::with_throttle(VaultOperation::CredentialPublicKey, throttle);
    let key = vault_operation(vault, &log, credential_id).await?;
    key.get("public_key_hex")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            log.failure("invalid_response", "missing_public_key");
            OwnKeyReadError::Failed(
                "credential.public_key answered without public_key_hex".to_string(),
            )
        })
}

/// Map an SDK call failure onto the fed-wire §8.5 dispatch taxonomy.
///
/// EXTRACTED SO IT CAN BE TESTED. Inline in `PeerDispatch::call` these arms
/// were unreachable by any test: in `cfg(test)` builds the consumer is `None`
/// and the dispatch returns early, so executing a single match required a live
/// daemon. Effect-collapse confirmed it -- rewriting any arm to a wrong sibling
/// left the whole suite green.
///
/// The distinctions are the serving half of exactly-once, so a wrong arm is a
/// double execution or an abandoned mutation rather than a wrong log line:
/// `NotDispatched` is the only outcome that asserts PROVEN NON-EXECUTION of
/// the whole call and lets the origin settle not_sent and retry, while
/// `Ambiguous` admits the module may have run and forces reconciliation.
/// Nothing here returns `DispatchOutcome::Unavailable`, which carries no
/// such proof.
fn classify_call_error(error: CallError) -> DispatchOutcome {
    // Read the daemon's route.open refusal while it is still typed: once the
    // error is turned into a string below, its code and detail are gone.
    // `route_open_refusal` is `None` for every other failure, including a
    // `NotSent` that is not a refusal (a dropped connection, for example).
    let hint = error.route_open_refusal().and_then(host_refusal_hint);
    // The SDK's whole-call proof trusts ConnectionInfo.daemon_ver from the
    // daemon-written connection file used by the successful handshake. The
    // version is not HMAC-covered; same-user file tampering is outside the
    // local trust boundary, just as for the daemon id and endpoint in that file.
    let proven = allows_non_dispatch_proof(error.never_forwarded(), error.not_sent_cause());
    match error {
        // The version gate refuses one route-open attempt, not necessarily the
        // whole managed call. The SDK exposes no whole-call proof on this variant.
        CallError::DaemonTooOld { daemon_ver } => DispatchOutcome::Ambiguous(format!(
            "daemon_too_old: route.open requires daemon 0.39.0 or newer (connected version: {daemon_ver})"
        )),
        CallError::Module(body)
            if matches!(
                body.code.as_str(),
                "module_reloading" | "unknown_channel" | "stale_route_epoch"
            ) =>
        {
            DispatchOutcome::Ambiguous(format!("unproven data-plane refusal: {}", body.code))
        }
        // The module's own typed error: relays verbatim (§8.5). The consumer
        // already decoded the ErrorBody, so re-serialize the same two fields;
        // ErrorBody is a closed struct, so this is value-identical to the
        // module's bytes.
        CallError::Module(body) => DispatchOutcome::ModuleError(
            serde_json::to_vec(&body).expect("ErrorBody serialization cannot fail"),
        ),
        // Proof of non-execution: module down/unroutable class.
        CallError::NotSent(e) if proven => DispatchOutcome::NotDispatched(e.to_string(), hint),
        CallError::NotSent(e) => DispatchOutcome::Ambiguous(format!("unproven non-dispatch: {e}")),
        CallError::OutcomeUnknown(e) => {
            DispatchOutcome::Ambiguous(format!("outcome unknown after send: {e}"))
        }
        // A dead route does not establish whether an earlier send ran.
        CallError::RouteDead(body) => {
            DispatchOutcome::Ambiguous(format!("route died: {}", body.code))
        }
        CallError::SubscriptionBackpressure(e) => {
            DispatchOutcome::Internal(format!("unexpected subscription error: {e}"))
        }
        // The SDK refuses a route whose handle no longer matches the live
        // binding BEFORE sending any frame, so this is proof of non-execution:
        // the module never saw the call.
        CallError::StaleRouteHandle(handle) => {
            DispatchOutcome::NotDispatched(format!("route handle went stale: {handle:?}"), None)
        }
        // Capability lookup found no registered provider before it selected a
        // route, so no target module could have received the call.
        CallError::CapabilityUnprovided { capability } => DispatchOutcome::NotDispatched(
            format!("capability was not provided: {capability}"),
            None,
        ),
        // Capability lookup found multiple providers before it selected a
        // route, so the SDK did not dispatch to any target module.
        CallError::CapabilityAmbiguous { capability, .. } => DispatchOutcome::NotDispatched(
            format!("capability matched multiple providers: {capability}"),
            None,
        ),
        // The SDK rejects an invalid capability name while validating the
        // request, before resolving or dispatching it to a target module.
        CallError::InvalidCapabilityIdentifier { capability } => DispatchOutcome::NotDispatched(
            format!("invalid capability identifier: {capability}"),
            None,
        ),
    }
}

fn allows_non_dispatch_proof(
    never_forwarded: Option<bool>,
    cause: Option<subc_client_rs::consumer::NotSentCause>,
) -> bool {
    use subc_client_rs::consumer::NotSentCause;
    // Requires SDK 0.32.20: an older reply waiter could mistake a missing
    // accepted entry for an unwritten one. Its close -> NotSent retry then
    // poisoned the whole-call history, even if a different cause ended the call.
    never_forwarded == Some(true)
        && matches!(
            cause,
            Some(
                NotSentCause::RouteOpenRefused { .. }
                    | NotSentCause::RouteOpenAbandoned
                    | NotSentCause::RouteTargetPinUnsupported
                    | NotSentCause::BeforeQueue
                    | NotSentCause::WriterCapacity
                    | NotSentCause::WriterRejected
                    | NotSentCause::DaemonRefusedBeforeForward { .. }
            )
        )
}

/// Reduce the daemon's `route.open` refusal to the closed hint fed-wire §8.5
/// lets a peer see on `fed_target_unavailable`.
///
/// Only subc's retryable route-open codes produce a hint: those say the
/// target may come up, which is what a peer's user should be told. A reason is
/// kept only beside the code that it belongs to and only when this crate names
/// it; subc's reason vocabulary is open, and an unknown value is dropped
/// rather than passed through. The refusal's message and
/// `detail.capability` are never read: they describe what is installed on
/// this machine.
pub(crate) fn host_refusal_hint(body: &subc_protocol::ErrorBody) -> Option<HostRefusalHint> {
    use subc_protocol::error_codes;
    let host_refusal = match body.code.as_str() {
        error_codes::MODULE_WARMING => HostRefusalCode::ModuleWarming,
        error_codes::MODULE_RELOADING => HostRefusalCode::ModuleReloading,
        error_codes::TARGET_UNAVAILABLE => HostRefusalCode::TargetUnavailable,
        error_codes::MODULE_TIMEOUT => HostRefusalCode::ModuleTimeout,
        _ => return None,
    };
    let reason = body
        .detail
        .as_ref()
        .and_then(|detail| detail.get("reason"))
        .and_then(serde_json::Value::as_str);
    let host_reason = match (host_refusal, reason) {
        (HostRefusalCode::ModuleWarming, Some(NotReadyReason::DECLARED_NOT_READY)) => {
            Some(HostRefusalReason::DeclaredNotReady)
        }
        (HostRefusalCode::ModuleWarming, Some(NotReadyReason::REQUIRED_CAPABILITY_UNPROVIDED)) => {
            Some(HostRefusalReason::RequiredCapabilityUnprovided)
        }
        // `expected_back` beside it only tells a client that repeating at once
        // is useless. The word alone says that the module comes back.
        (HostRefusalCode::TargetUnavailable, Some("restoring")) => {
            Some(HostRefusalReason::Restoring)
        }
        _ => None,
    };
    Some(HostRefusalHint {
        host_refusal,
        host_reason,
    })
}

/// The cancel handles of one peer's calls that are still pending on the local
/// consumer, keyed by the call's effect. [`LocalDispatch::cancel`] looks a
/// call up here to send its loopback CANCEL.
#[derive(Default)]
struct PendingCancels {
    next_ticket: std::sync::atomic::AtomicU64,
    calls: std::sync::Mutex<PendingCancelMap>,
}

/// Each entry holds the registering call's ticket and its cancel handle.
type PendingCancelMap =
    std::collections::HashMap<fed_core::frame::EffectRef, (u64, Arc<subc_client_rs::CancelHandle>)>;

impl PendingCancels {
    fn lock(&self) -> std::sync::MutexGuard<'_, PendingCancelMap> {
        self.calls.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Keeps `handle` findable by `effect` until the returned guard drops.
    fn register(
        self: &Arc<Self>,
        effect: &fed_core::frame::EffectRef,
        handle: subc_client_rs::CancelHandle,
    ) -> PendingCancelGuard {
        let ticket = self
            .next_ticket
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.lock()
            .insert(effect.clone(), (ticket, Arc::new(handle)));
        PendingCancelGuard {
            pending: Arc::clone(self),
            effect: effect.clone(),
            ticket,
        }
    }

    fn handle(
        &self,
        effect: &fed_core::frame::EffectRef,
    ) -> Option<Arc<subc_client_rs::CancelHandle>> {
        self.lock()
            .get(effect)
            .map(|(_, handle)| Arc::clone(handle))
    }
}

/// Removes a call's cancel handle when its dispatch ends or is dropped. The
/// ticket keeps a guard from removing a newer call's handle for the same
/// effect.
struct PendingCancelGuard {
    pending: Arc<PendingCancels>,
    effect: fed_core::frame::EffectRef,
    ticket: u64,
}

impl Drop for PendingCancelGuard {
    fn drop(&mut self) {
        let mut calls = self.pending.lock();
        if calls
            .get(&self.effect)
            .is_some_and(|(ticket, _)| *ticket == self.ticket)
        {
            calls.remove(&self.effect);
        }
    }
}

#[async_trait::async_trait]
impl LocalDispatch for PeerDispatch {
    fn supports_target_pins(&self) -> bool {
        self.inner.supports_target_pins()
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_claim(
        &self,
        module: &str,
        surface: CallSurfaceKind,
        claim: Option<&serde_json::Value>,
        origin: Option<&serde_json::Value>,
        max_claims: usize,
        module_window: usize,
        target_pin: Option<&RouteTargetPin>,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        if claim.is_none() && origin.is_none() {
            return Ok(crate::forwarder::PreparedDispatch::default());
        }
        match (self.federated_peer, self.inner.federated_scopes.get()) {
            (Some(peer), Some(scopes)) => {
                scopes
                    .prepare_claim(
                        peer,
                        module,
                        surface,
                        (self.identity)(),
                        claim,
                        origin,
                        max_claims,
                        module_window,
                        target_pin,
                    )
                    .await
            }
            _ => Err("fed_claim_unsupported"),
        }
    }
    fn permits_module(&self, module: &str) -> bool {
        peer_route_permits_module(module, &(self.identity)())
    }

    fn permits_call(&self, module: &str, surface: CallSurfaceKind, name: &str) -> bool {
        peer_route_permits_call(module, surface, name, &(self.identity)())
    }

    async fn call(
        &self,
        effect: &fed_core::frame::EffectRef,
        module: &str,
        surface: CallSurfaceKind,
        body: Vec<u8>,
        framed: bool,
    ) -> DispatchOutcome {
        // Recorded before the selector is chosen, so a provider replaced
        // before the call goes out is caught as in `call_prepared`.
        let provider_registration = self.current_provider_registration(module);
        let selector = match self.prepare_federated_scope_selector(module).await {
            Ok(selector) => selector,
            Err(error) => return DispatchOutcome::NotDispatched(error, None),
        };
        let op = if framed {
            crate::forwarder::canonicalize_framed_management_body(&body)
        } else if surface == CallSurfaceKind::Management {
            crate::forwarder::canonicalize_management_body(&body)
        } else {
            crate::forwarder::canonicalize_call_body(&body)
        }
        .map(|call| call.name)
        .unwrap_or_else(|_| "unknown".to_owned());
        self.call_prepared(
            effect,
            module,
            &op,
            surface,
            body,
            framed,
            crate::forwarder::PreparedDispatch {
                selector,
                provider_registration,
                ..Default::default()
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_prepared(
        &self,
        effect: &fed_core::frame::EffectRef,
        module: &str,
        op: &str,
        surface: CallSurfaceKind,
        body: Vec<u8>,
        framed: bool,
        mut prepared: crate::forwarder::PreparedDispatch,
    ) -> DispatchOutcome {
        let mut timings = prepared
            .timings
            .take()
            .unwrap_or_else(PeerDispatchTimings::new);
        // Refusals can follow a slow preparation await too, so every outcome
        // passes through the same threshold check, even before an SDK call.
        macro_rules! finish {
            ($outcome:expr) => {{
                let outcome = $outcome;
                timings.log("dispatch", module, op, surface, self.federated_peer);
                return outcome;
            }};
        }
        // Runs before anything can act on the call, a module or this program.
        macro_rules! check_send {
            () => {
                if !self.may_send() {
                    finish!(DispatchOutcome::NotExposed);
                }
            };
        }
        let identity = (self.identity)();
        if crate::remote_pairing_batch::offer_operation(module, surface, op) {
            if framed {
                finish!(DispatchOutcome::BuiltinError {
                    code: "fed_bad_request",
                    message: "batch offers take JSON params".into()
                });
            }
            let Some(offers) = &self.batch_offers else {
                finish!(DispatchOutcome::BuiltinError {
                    code: "fed_not_authorized",
                    message: "not an eligible remote pairing device".into()
                });
            };
            check_send!();
            finish!(offers.serve(op, &body).await);
        }
        let name = if module == "claustrum" || module == crate::consent_key::MODULE {
            let canonical = if framed {
                crate::forwarder::canonicalize_framed_management_body(&body)
            } else if surface == CallSurfaceKind::Management {
                crate::forwarder::canonicalize_management_body(&body)
            } else {
                crate::forwarder::canonicalize_call_body(&body)
            };
            match canonical {
                Ok(call) => call.name,
                Err(_) => finish!(DispatchOutcome::NotExposed),
            }
        } else {
            String::new()
        };
        if !peer_route_permits_call(module, surface, &name, &identity) {
            finish!(DispatchOutcome::NotExposed);
        }
        if crate::consent_key::is_phone_consent_key_call(module, surface, &name) {
            check_send!();
            finish!(self.serve_consent_key_call(&body, framed).await);
        }
        if crate::consent_key::is_approval_operation(module, surface, &name) {
            if framed
                || !matches!(
                    name.as_str(),
                    crate::presence::ANSWER | crate::presence::REQUEST_STATUS
                )
            {
                finish!(DispatchOutcome::NotExposed);
            }
            let (Some(peer), Some(presence)) = (self.federated_peer, self.inner.presence()) else {
                finish!(DispatchOutcome::NotDispatched(
                    "presence service is not installed".into(),
                    None
                ));
            };
            check_send!();
            if name == crate::presence::REQUEST_STATUS {
                finish!(
                    presence
                        .serve_request_status(peer, self.pairing_counter, &body)
                        .await
                );
            }
            finish!(
                presence
                    .serve_answer(peer, self.pairing_counter, &body)
                    .await
            );
        }
        if crate::runtime::declared_operations::is_own_declared_operation_call(
            module, surface, &name,
        ) {
            if framed {
                finish!(DispatchOutcome::NotExposed);
            }
            let Some(operations) = self.own_declared_operations.as_ref() else {
                finish!(DispatchOutcome::NotDispatched(
                    "declared operation switches are not installed".into(),
                    None
                ));
            };
            check_send!();
            finish!(operations.serve(&name, &body).await);
        }
        let declaration_fence = prepared.declaration_fence.take();
        let relay_target = prepared.relay_target.take();
        let target_pin = relay_target.as_ref().and_then(RelayTarget::pin);
        let placed = prepared.provider_registration.is_some();
        let mut provider_registration = prepared.provider_registration.take();
        macro_rules! check_prepared_provider {
            () => {
                if let Some(expected) = &provider_registration {
                    let current = self
                        .inner
                        .federated_scopes
                        .get()
                        .and_then(|scopes| scopes.provider_registration(module).ok());
                    if current.as_ref() != Some(expected) {
                        finish!(DispatchOutcome::NotDispatched(
                            "provider registration changed after scope placement".into(),
                            None
                        ));
                    }
                }
            };
        }
        check_prepared_provider!();
        let target = match surface {
            CallSurfaceKind::Tool => RouteTarget::ToolProvider {
                module_id: module.to_string(),
            },
            CallSurfaceKind::Management => RouteTarget::ManagementSurface {
                module_id: module.to_string(),
            },
        };
        let scope_selector = match (prepared.selector.clone(), placed) {
            (selector, true) | (selector @ Some(_), false) => selector,
            (None, false) => {
                // A call with neither an agent claim nor call-origin details is placed here, under the peer's
                // base scope or none. Record the registration this placement
                // is for, so the checks below refuse the call if the provider
                // is replaced while it waits, in either opt-in direction.
                provider_registration = self.current_provider_registration(module);
                match timings
                    .measure(
                        PeerDispatchStage::Scope,
                        self.prepare_federated_scope_selector(module),
                    )
                    .await
                {
                    Ok(selector) => selector,
                    Err(error) => finish!(DispatchOutcome::NotDispatched(error, None)),
                }
            }
        };
        let _placement = prepared;
        let _class_use = self.inner.use_route_build_class(
            &target,
            &identity,
            scope_selector.as_ref(),
            target_pin,
        );
        // A verified session must not travel on a route bound without its
        // class, nor an unverified one on a verified route: close the cached
        // route when the class changed so the SDK reopens with this bind.
        // Refused calls never reach a route, so this runs only past the gate.
        timings
            .measure(
                PeerDispatchStage::Rebind,
                self.inner.rebind_route_for_build_class(
                    &target,
                    &identity,
                    scope_selector.as_ref(),
                    target_pin,
                ),
            )
            .await;
        // Admission and quota already succeeded. A shared module window queues
        // base and claim routes like the SDK queues calls on one full route.
        let _window = match (self.federated_peer, self.inner.federated_scopes.get()) {
            (Some(peer), Some(scopes)) => Some(
                timings
                    .measure(
                        PeerDispatchStage::Window,
                        scopes.acquire_module_window(peer, module, surface),
                    )
                    .await,
            ),
            _ => None,
        };
        check_prepared_provider!();
        let mut route_lease = match (self.federated_peer, self.inner.federated_scopes.get()) {
            (Some(peer), Some(scopes)) => match timings
                .measure(
                    PeerDispatchStage::BindRoute,
                    scopes.bind_route(
                        peer,
                        module,
                        surface,
                        identity.clone(),
                        scope_selector.clone(),
                        target_pin,
                        false,
                    ),
                )
                .await
            {
                Ok(lease) => Some(lease),
                Err(error) => finish!(DispatchOutcome::NotDispatched(error, None)),
            },
            _ => None,
        };
        timings
            .measure(
                PeerDispatchStage::Rebind2,
                self.inner.rebind_route_for_build_class(
                    &target,
                    &identity,
                    scope_selector.as_ref(),
                    target_pin,
                ),
            )
            .await;
        // The forwarder owns the call's lifetime (the fed deadline for a pure
        // call, the dispatch bound for a ledgered one) and drops this future
        // when it ends it; this local timeout is only the backstop for a
        // forwarder bug, so it uses the protocol's maximum deadline.
        let opts = CallOptions {
            scope: scope_selector,
            timeout: Duration::from_millis(fed_core::profile::MAX_DEADLINE_MS),
            ..CallOptions::default()
        };
        #[cfg(test)]
        let opts = CallOptions {
            timeout: self
                .inner
                .test_hooks
                .call_timeout
                .lock()
                .unwrap()
                .unwrap_or(opts.timeout),
            ..opts
        };
        #[cfg(test)]
        check_prepared_provider!();
        // A scripted outcome stands for the module, so the hand-over is here.
        #[cfg(test)]
        if self.inner.test_hooks.stands_for_the_module() {
            check_send!();
        }
        #[cfg(test)]
        if let Some(outcome) = self
            .inner
            .test_hooks
            .before_dispatch(&identity, &body, framed)
            .await
        {
            finish!(outcome);
        }
        let Some(consumer) = self.inner.consumer() else {
            // Nothing was sent, so the module cannot have run the call.
            finish!(DispatchOutcome::NotDispatched(
                CONSUMER_NOT_CONNECTED.to_string(),
                None
            ));
        };
        if let (Some(peer), Some(scopes)) = (self.federated_peer, self.inner.federated_scopes.get())
        {
            loop {
                timings
                    .measure(
                        PeerDispatchStage::Rebind2,
                        self.inner.rebind_route_for_build_class(
                            &target,
                            &identity,
                            opts.scope.as_ref(),
                            target_pin,
                        ),
                    )
                    .await;
                if let Some(lease) = &route_lease {
                    if timings
                        .measure(
                            PeerDispatchStage::BindRoute,
                            scopes.route_lease_is_open(lease),
                        )
                        .await
                    {
                        break;
                    }
                }
                route_lease = match timings
                    .measure(
                        PeerDispatchStage::BindRoute,
                        scopes.bind_route(
                            peer,
                            module,
                            surface,
                            identity.clone(),
                            opts.scope.clone(),
                            target_pin,
                            false,
                        ),
                    )
                    .await
                {
                    Ok(lease) => Some(lease),
                    Err(error) => finish!(DispatchOutcome::NotDispatched(error, None)),
                };
            }
        }
        check_prepared_provider!();
        // The two SDK calls return different future types, so each branch
        // awaits its own reply; both register the cancel handle the same way.
        // The handle stays findable for exactly as long as this call can still
        // be cancelled: the SDK sends nothing for a call whose reply future is
        // gone.
        if declaration_fence.is_some() || matches!(relay_target, Some(RelayTarget::Unpinned)) {
            let outcome = timings
                .measure(PeerDispatchStage::Call, async {
                    let mut request_options = opts.clone();
                    request_options.scope = None;
                    let route = match self
                        .inner
                        .open_forward_route(
                            consumer,
                            target,
                            identity,
                            opts,
                            target_pin.cloned(),
                            declaration_fence
                                .as_ref()
                                .map(|fence| fence.for_session(self.proof_level())),
                        )
                        .await
                    {
                        Ok(route) => route,
                        // Opening is separate from sending. There is no prior
                        // request whose delivery this error could be hiding.
                        Err((reason, hint)) => {
                            return DispatchOutcome::NotDispatched(reason, hint);
                        }
                    };
                    if !self.may_send() {
                        return DispatchOutcome::NotExposed;
                    }
                    // Send once on the checked route. A managed call could
                    // resend without rechecking the declaration grant or, on
                    // an older daemon, after an unproven refusal.
                    let management = surface == CallSurfaceKind::Management;
                    let (cancel, reply) = consumer.request_cancellable_with_reply(
                        &route,
                        body,
                        management && framed,
                        request_options,
                    );
                    let _pending = self.pending_cancels.register(effect, cancel);
                    match reply.await {
                        Ok(reply) => DispatchOutcome::Response {
                            binary: reply.is_binary(),
                            body: reply.into_body(),
                        },
                        Err(error) => classify_call_error(error),
                    }
                })
                .await;
            finish!(outcome);
        }

        check_send!();
        let reply = if framed {
            // The forwarder built `body` with the same codec, so it decodes;
            // failing here is a local bug, caught before anything is sent.
            let (head, payload) = match subc_protocol::framed_body::decode(&body) {
                Ok(parts) => parts,
                Err(error) => {
                    finish!(DispatchOutcome::Internal(format!("framed body: {error}")));
                }
            };
            // The SDK re-encodes the head with the same serializer, so the
            // module receives exactly `body`, with FLAG_BINARY on the request.
            timings
                .measure(PeerDispatchStage::Call, async {
                    if let Some(pin) = target_pin {
                        let (cancel, reply) = consumer
                            .call_framed_cancellable_with_reply_with_target_pin(
                                target,
                                identity,
                                pin.clone(),
                                head,
                                payload.to_vec(),
                                opts,
                            );
                        let _pending = self.pending_cancels.register(effect, cancel);
                        reply.await
                    } else {
                        let (cancel, reply) = consumer.call_framed_cancellable_with_reply(
                            target,
                            identity,
                            head,
                            payload.to_vec(),
                            opts,
                        );
                        let _pending = self.pending_cancels.register(effect, cancel);
                        reply.await
                    }
                })
                .await
        } else {
            timings
                .measure(PeerDispatchStage::Call, async {
                    if let Some(pin) = target_pin {
                        let (cancel, reply) = consumer.call_cancellable_with_reply_with_target_pin(
                            target,
                            identity,
                            pin.clone(),
                            body,
                            opts,
                        );
                        let _pending = self.pending_cancels.register(effect, cancel);
                        reply.await
                    } else {
                        let (cancel, reply) =
                            consumer.call_cancellable_with_reply(target, identity, body, opts);
                        let _pending = self.pending_cancels.register(effect, cancel);
                        reply.await
                    }
                })
                .await
        };
        let outcome = match reply {
            Ok(reply) => {
                let binary = reply.is_binary();
                DispatchOutcome::Response {
                    body: reply.into_body(),
                    binary,
                }
            }
            Err(error) => {
                self.inner.refresh_catalog_if_target_changed(&error);
                classify_call_error(error)
            }
        };
        finish!(outcome)
    }

    async fn cancel(&self, effect: &fed_core::frame::EffectRef) {
        #[cfg(test)]
        self.inner
            .test_hooks
            .cancel_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // The SDK waits for room on the connection's writer, bounded only by
        // the call's own backstop deadline (an hour). The forwarder answers
        // the peer after this returns, so a congested writer may delay that
        // answer by at most this long; the CANCEL is advisory anyway.
        const CANCEL_WRITE_WAIT: Duration = Duration::from_secs(1);
        let Some(handle) = self.pending_cancels.handle(effect) else {
            // No request is pending: the call already ended, or never got as
            // far as the consumer.
            return;
        };
        match timeout(CANCEL_WRITE_WAIT, handle.cancel()).await {
            Ok(outcome) => tracing::debug!(target: "subc", effect_id = %effect, detail = ?outcome,
                "cancelled a call at its module"),
            Err(_) => tracing::warn!(target: "subc", effect_id = %effect,
                "could not cancel a call at its module: the consumer's writer stayed full"),
        }
    }
}

/// Check the exact identity passed to subc, not an earlier roster snapshot.
pub(crate) fn peer_route_permits_module(module: &str, identity: &BindIdentity) -> bool {
    !fed_core::profile::CONSUMED_SERVICES.contains(&module)
        || identity.harness.starts_with("fed-computer:")
}

fn peer_route_permits_call(
    module: &str,
    surface: CallSurfaceKind,
    name: &str,
    identity: &BindIdentity,
) -> bool {
    // The built-in approval operations take the place of exposure with a
    // caller rule, rather than a module exposure entry.
    if crate::consent_key::is_approval_operation(module, surface, name) {
        return crate::consent_key::approval_identity_admits(identity, name);
    }
    if crate::runtime::declared_operations::is_own_declared_operation_call(module, surface, name) {
        return crate::runtime::declared_operations::identity_admits_own_call(identity, name);
    }
    if crate::remote_pairing_batch::offer_operation(module, surface, name) {
        return name != crate::remote_pairing_batch::OFFER_WATCH
            && (identity.harness.starts_with("fed-phone:")
                || identity.harness.starts_with("fed-app:"));
    }
    if module == "claustrum" {
        if surface != CallSurfaceKind::Management {
            return false;
        }
        if fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&name) {
            return identity
                .harness
                .strip_prefix("fed-")
                .and_then(|harness| harness.split_once(':'))
                .is_some_and(|(class, _)| {
                    crate::roster::DeviceClass::may_call_vault_operation_class(class, name)
                });
        }
    }
    peer_route_permits_module(module, identity)
}

#[cfg(test)]
mod consumed_route_tests {
    use super::*;
    use crate::subscription::{PeerWatchRoutes, WatchRoutes};

    fn release_phone_identity(session: &str) -> BindIdentity {
        let mut identity = BindIdentity::new("fed-phone:test", session);
        identity.build_class = Some(subc_protocol::BUILD_CLASS_PRODUCTION.into());
        identity
    }

    async fn start_declared_tool(
        identity: BindIdentity,
        audience: PhoneAudience,
        target: serde_json::Value,
    ) -> (
        Arc<ConsumerDispatchShared>,
        scripted_daemon::ScriptedDaemon,
        tokio::task::JoinHandle<DispatchOutcome>,
    ) {
        let (inner, mut daemon) =
            scripted_daemon::start_with_manual_route_opens("declared-tool").await;
        let dispatch = PeerDispatch::new(Arc::clone(&inner), identity);
        let mut call = tokio::spawn(async move {
            dispatch
                .call_prepared(
                    &fed_core::frame::EffectRef {
                        incarnation: "test".into(),
                        seq: 1,
                    },
                    "quota",
                    "read",
                    CallSurfaceKind::Tool,
                    br#"{"name":"read","arguments":{}}"#.to_vec(),
                    false,
                    crate::forwarder::PreparedDispatch {
                        declaration_fence: Some(crate::runtime::DeclarationFence::scripted(
                            audience,
                        )),
                        ..Default::default()
                    },
                )
                .await
        });
        let open = tokio::select! {
            result = &mut call => panic!("declaration route was not opened: {:?}", result.unwrap()),
            open = daemon.next_of(FrameType::Request) => open,
        };
        assert_eq!(open.header.channel, 0);
        use scripted_daemon::{FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};
        daemon.send(scripted_daemon::reply(
            FrameType::Response,
            0,
            0,
            open.header.corr,
            serde_json::to_vec(
                &serde_json::json!({"op":"route.open","route_channel":FIRST_ROUTE_CHANNEL,
                "route_epoch":ROUTE_EPOCH,"request_window":1,"target":target}),
            )
            .unwrap(),
        ));
        (inner, daemon, call)
    }

    async fn declared_tool_against_target(
        identity: BindIdentity,
        audience: PhoneAudience,
        target: serde_json::Value,
        should_send: bool,
    ) {
        use scripted_daemon::{FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};
        let (inner, mut daemon, mut call) = start_declared_tool(identity, audience, target).await;
        let result = tokio::select! {
            result = &mut call => result.unwrap(),
            request = daemon.next_of(FrameType::Request) => {
                assert!(should_send, "a declaration mismatch sent a module request");
                assert_eq!((request.header.channel, request.header.epoch), (FIRST_ROUTE_CHANNEL, ROUTE_EPOCH));
                daemon.send(scripted_daemon::reply(FrameType::Response, request.header.channel,
                    request.header.epoch, request.header.corr, b"{}".to_vec()));
                timeout(Duration::from_secs(30), call).await.unwrap().unwrap()
            }
        };
        if should_send {
            assert!(
                matches!(result, DispatchOutcome::Response { binary: false, .. }),
                "{result:?}"
            );
        } else {
            assert!(
                matches!(result, DispatchOutcome::NotDispatched(_, None)),
                "{result:?}"
            );
            timeout(
                Duration::from_secs(30),
                inner.catalog_refresh_requested.notified(),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn declared_operation_digest_mismatch_is_never_sent() {
        declared_tool_against_target(
            release_phone_identity("test"),
            PhoneAudience::Phone,
            serde_json::json!({"kind":"spawn","spawn":7,"incarnation":"daemon",
            "first_party":false,"authority_epoch":1,"approved_declarations_digest":"0".repeat(64),
            "effective_declarations_digest":"a".repeat(64)}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn declared_operation_prefix_child_is_never_sent() {
        declared_tool_against_target(
            release_phone_identity("test"),
            PhoneAudience::Phone,
            serde_json::json!({"kind":"prefix","incarnation":"daemon","first_party":false}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn declared_operation_matched_target_dispatches() {
        declared_tool_against_target(
            release_phone_identity("test"),
            PhoneAudience::Phone,
            serde_json::json!({"kind":"spawn","spawn":7,"incarnation":"daemon",
            "first_party":false,"authority_epoch":1,"approved_declarations_digest":"0".repeat(64),
            "effective_declarations_digest":"b".repeat(64)}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn declared_tool_keeps_the_binary_reply_flag() {
        let (_inner, mut daemon, call) = start_declared_tool(
            release_phone_identity("test"),
            PhoneAudience::Phone,
            declared_target(7),
        )
        .await;
        let request = daemon.next_of(FrameType::Request).await;
        assert_eq!(request.header.channel, scripted_daemon::FIRST_ROUTE_CHANNEL);
        assert!(!request.header.flags.is_binary());
        let bytes = [0xff, 0x00, 0x41];
        daemon.send(
            Frame::build(
                FrameType::Response,
                Flags::new(true, Priority::Passive, true),
                request.header.channel,
                request.header.epoch,
                request.header.corr,
                bytes.to_vec(),
            )
            .unwrap(),
        );
        let outcome = timeout(Duration::from_secs(30), call)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(&outcome, DispatchOutcome::Response { binary: true, body } if body == &bytes),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn declared_tool_returns_first_busy_refusal_without_resending() {
        let (_inner, mut daemon, mut call) = start_declared_tool(
            release_phone_identity("test"),
            PhoneAudience::Phone,
            declared_target(7),
        )
        .await;
        let first = daemon.next_of(FrameType::Request).await;
        assert_eq!(first.header.channel, scripted_daemon::FIRST_ROUTE_CHANNEL);
        daemon.send(
            Frame::build(
                FrameType::Error,
                Flags::new(false, Priority::Passive, false).with_daemon_origin(),
                first.header.channel,
                first.header.epoch,
                first.header.corr,
                br#"{"code":"route_busy","message":"full","detail":{"reason":"no_credit"}}"#
                    .to_vec(),
            )
            .unwrap(),
        );
        let result = tokio::select! {
            result = &mut call => result.unwrap(),
            request = daemon.next_of(FrameType::Request) => {
                panic!("a declared tool sent another request on channel {}", request.header.channel);
            }
        };
        assert!(
            matches!(result, DispatchOutcome::NotDispatched(_, None)),
            "{result:?}"
        );
    }

    async fn declared_watch_against_target(
        identity: BindIdentity,
        audience: PhoneAudience,
        matches: bool,
    ) {
        let (inner, mut daemon) =
            scripted_daemon::start_with_manual_route_opens("declared-watch").await;
        let dispatch = Arc::clone(&inner);
        let mut watch = tokio::spawn(async move {
            dispatch
                .subscribe_management(
                    "quota",
                    identity,
                    b"{}".to_vec(),
                    None,
                    None,
                    Some(
                        crate::runtime::DeclarationFence::scripted(audience)
                            .for_session(crate::runtime::ProofLevel::None),
                    ),
                    &tokio_util::sync::CancellationToken::new(),
                    &mut PeerDispatchTimings::new(),
                )
                .await
        });
        let open = tokio::select! {
            result = &mut watch => panic!("declaration watch route was not opened: {:?}", result.unwrap().err()),
            open = daemon.next_of(FrameType::Request) => open,
        };
        assert_eq!(open.header.channel, 0);
        use scripted_daemon::{FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};
        let digest = if matches { "b" } else { "a" }.repeat(64);
        daemon.send(scripted_daemon::reply(
                FrameType::Response, 0, 0, open.header.corr,
                serde_json::to_vec(&serde_json::json!({"op":"route.open","route_channel":FIRST_ROUTE_CHANNEL,
                    "route_epoch":ROUTE_EPOCH,"target":{"kind":"spawn","spawn":7,"incarnation":"daemon",
                    "first_party":false,"authority_epoch":1,"approved_declarations_digest":"0".repeat(64),
                    "effective_declarations_digest":digest}})).unwrap(),
            ));
        if matches {
            let active = timeout(Duration::from_secs(30), watch)
                .await
                .unwrap()
                .unwrap()
                .expect("the matched target opens a watch");
            let request = daemon.next_of(FrameType::Request).await;
            assert_eq!(
                (request.header.channel, request.header.epoch),
                (FIRST_ROUTE_CHANNEL, ROUTE_EPOCH)
            );
            drop(active);
        } else {
            tokio::select! {
                result = &mut watch => assert!(result.unwrap().is_err()),
                _ = daemon.next_of(FrameType::Request) => panic!("a mismatch sent a module watch request"),
            }
        }
    }

    #[tokio::test]
    async fn declared_operation_watch_sends_only_on_the_checked_route() {
        for matches in [true, false] {
            declared_watch_against_target(
                release_phone_identity("test:watch"),
                PhoneAudience::Phone,
                matches,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn declared_operation_app_tool_uses_checked_route_without_release_proof() {
        declared_tool_against_target(
            BindIdentity::new("fed-app:test", "test"),
            PhoneAudience::App,
            declared_target(7),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn declared_operation_app_watch_uses_checked_route_without_release_proof() {
        declared_watch_against_target(
            BindIdentity::new("fed-app:test", "test:watch"),
            PhoneAudience::App,
            true,
        )
        .await;
    }

    #[test]
    fn declared_operation_route_requires_the_granted_audience() {
        let phone = crate::runtime::DeclarationFence::scripted(PhoneAudience::Phone);
        let app = crate::runtime::DeclarationFence::scripted(PhoneAudience::App);
        let verified_phone = release_phone_identity("test");
        let unproven_phone = BindIdentity::new("fed-phone:test", "test");
        let app_identity = BindIdentity::new("fed-app:test", "test");
        assert!(phone.permits_identity(&verified_phone));
        assert!(!phone.permits_identity(&unproven_phone));
        assert!(!phone.permits_identity(&app_identity));
        assert!(!app.permits_identity(&verified_phone));
        assert!(app.permits_identity(&app_identity));
    }

    /// A route.open target for the provider at `spawn`. The scripted fence was
    /// taken from spawn 7, so any other spawn is a provider that replaced it.
    fn declared_target(spawn: u64) -> serde_json::Value {
        serde_json::json!({"kind":"spawn","spawn":spawn,"incarnation":"daemon",
            "first_party":false,"authority_epoch":1,"approved_declarations_digest":"0".repeat(64),
            "effective_declarations_digest":"b".repeat(64)})
    }

    /// A management call body, framed with a two-byte payload or plain JSON.
    fn management_body(framed: bool) -> Vec<u8> {
        let head = serde_json::json!({"method":"usage.set","params":{}});
        if framed {
            subc_protocol::framed_body::encode(&head, &[0, 255]).unwrap()
        } else {
            serde_json::to_vec(&head).unwrap()
        }
    }

    /// Start a phone's management call, admitted by a declaration when
    /// `declared` and by the expose profile otherwise, and answer its
    /// route.open with `target`. The call is still running on return.
    async fn start_management_call(
        label: &str,
        declared: bool,
        framed: bool,
        target: Option<serde_json::Value>,
    ) -> (
        Arc<ConsumerDispatchShared>,
        scripted_daemon::ScriptedDaemon,
        tokio::task::JoinHandle<DispatchOutcome>,
    ) {
        let (inner, mut daemon) = scripted_daemon::start_with_manual_route_opens(label).await;
        let mut identity = BindIdentity::new("fed-phone:test", "test");
        identity.build_class = Some(subc_protocol::BUILD_CLASS_PRODUCTION.into());
        let dispatch = PeerDispatch::new(Arc::clone(&inner), identity);
        let call = tokio::spawn(async move {
            dispatch
                .call_prepared(
                    &fed_core::frame::EffectRef {
                        incarnation: "test".into(),
                        seq: 1,
                    },
                    "quota",
                    "usage.set",
                    CallSurfaceKind::Management,
                    management_body(framed),
                    framed,
                    crate::forwarder::PreparedDispatch {
                        declaration_fence: declared.then(|| {
                            crate::runtime::DeclarationFence::scripted(PhoneAudience::Phone)
                        }),
                        ..Default::default()
                    },
                )
                .await
        });
        let open = daemon.next_of(FrameType::Request).await;
        assert_eq!(open.header.channel, 0);
        let mut opened = serde_json::json!({"op":"route.open",
            "route_channel":scripted_daemon::FIRST_ROUTE_CHANNEL,
            "route_epoch":scripted_daemon::ROUTE_EPOCH});
        if let Some(target) = target {
            opened["target"] = target;
        }
        daemon.send(scripted_daemon::reply(
            FrameType::Response,
            0,
            0,
            open.header.corr,
            serde_json::to_vec(&opened).unwrap(),
        ));
        (inner, daemon, call)
    }

    /// Take the module request from the checked route, check that it carries
    /// the call's exact body and request flag, and answer it with `reply`,
    /// marked binary when `binary`.
    async fn answer_management_call(
        daemon: &mut scripted_daemon::ScriptedDaemon,
        framed: bool,
        reply: &[u8],
        binary: bool,
    ) {
        use scripted_daemon::{FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};
        let request = daemon.next_of(FrameType::Request).await;
        assert_eq!(
            (request.header.channel, request.header.epoch),
            (FIRST_ROUTE_CHANNEL, ROUTE_EPOCH)
        );
        assert_eq!(request.header.flags.is_binary(), framed);
        assert_eq!(request.body, management_body(framed));
        let mut response = scripted_daemon::reply(
            FrameType::Response,
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            reply.to_vec(),
        );
        response.header.flags =
            subc_protocol::Flags::new(binary, subc_protocol::Priority::Interactive, false);
        daemon.send(response);
    }

    /// Prove the consumer wrote no module request and no second route.open
    /// after the call ended. The consumer answers a ping in order, so a Pong
    /// arriving before any Request shows nothing else was queued.
    async fn assert_nothing_else_sent(daemon: &mut scripted_daemon::ScriptedDaemon) {
        daemon.send(scripted_daemon::reply(
            FrameType::Ping,
            0,
            0,
            998,
            Vec::new(),
        ));
        let next = daemon
            .next_of_any(&[FrameType::Request, FrameType::Pong])
            .await;
        assert_eq!(next.header.ty, FrameType::Pong, "{:?}", next.header);
    }

    #[tokio::test]
    async fn declared_plain_management_call_is_sent_on_the_checked_route() {
        let (_inner, mut daemon, call) =
            start_management_call("declared-plain", true, false, Some(declared_target(7))).await;
        answer_management_call(&mut daemon, false, br#"{"ok":true}"#, false).await;
        let result = timeout(Duration::from_secs(30), call)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(&result, DispatchOutcome::Response { body, binary: false } if body == br#"{"ok":true}"#),
            "{result:?}"
        );
        assert_nothing_else_sent(&mut daemon).await;
    }

    #[tokio::test]
    async fn declared_framed_management_call_keeps_the_binary_reply_flag() {
        let (_inner, mut daemon, call) =
            start_management_call("declared-framed", true, true, Some(declared_target(7))).await;
        answer_management_call(&mut daemon, true, &[1, 2, 255], true).await;
        let result = timeout(Duration::from_secs(30), call)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(&result, DispatchOutcome::Response { body, binary: true } if body == &[1, 2, 255]),
            "{result:?}"
        );
        assert_nothing_else_sent(&mut daemon).await;
    }

    #[tokio::test]
    async fn declared_management_call_to_a_replaced_provider_is_never_sent() {
        for framed in [false, true] {
            let (inner, mut daemon, call) =
                start_management_call("declared-replaced", true, framed, Some(declared_target(8)))
                    .await;
            let result = timeout(Duration::from_secs(30), call)
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(result, DispatchOutcome::NotDispatched(_, None)),
                "framed {framed}: {result:?}"
            );
            timeout(
                Duration::from_secs(30),
                inner.catalog_refresh_requested.notified(),
            )
            .await
            .unwrap();
            assert_nothing_else_sent(&mut daemon).await;
        }
    }

    #[tokio::test]
    async fn profile_granted_management_calls_keep_their_reply_flags() {
        for (framed, binary) in [(false, false), (false, true), (true, true)] {
            let (_inner, mut daemon, call) =
                start_management_call("profile-management", false, framed, None).await;
            answer_management_call(&mut daemon, framed, b"reply", binary).await;
            let result = timeout(Duration::from_secs(30), call)
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(&result, DispatchOutcome::Response { body, binary: flag } if body == b"reply" && *flag == binary),
                "framed {framed}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn slow_peer_watch_open_includes_sdk_route_open_and_keeps_fast_opens_quiet() {
        let mark = crate::rdv_control::install_test_logger();
        let (inner, mut daemon) =
            scripted_daemon::start_with_manual_route_opens("slow-peer-watch").await;
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let routes = Arc::new(
            PeerWatchRoutes::new(
                inner,
                Arc::new(|| BindIdentity::new("fed-phone:peer", "test:watch")),
            )
            .with_federated_peer(peer),
        );
        let module = "slow-peer-watch-test";
        let opening = tokio::spawn({
            let routes = Arc::clone(&routes);
            async move {
                routes
                    .subscribe(module, "watch_op", b"private request".to_vec(), None)
                    .await
            }
        });
        let open = daemon.next_of(FrameType::Request).await;
        assert!(matches!(
            serde_json::from_slice::<ClientControlRequest>(&open.body).unwrap(),
            ClientControlRequest::RouteOpen { .. }
        ));
        // Keep real socket I/O on the running clock; only the held route.open
        // uses simulated time so its contribution is deterministic and quick.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        daemon.send(scripted_daemon::reply(
            FrameType::Response,
            0,
            0,
            open.header.corr,
            serde_json::to_vec(&ClientControlResponse::RouteOpen {
                route_channel: scripted_daemon::FIRST_ROUTE_CHANNEL,
                route_epoch: scripted_daemon::ROUTE_EPOCH,
                request_window: None,
                watch_window: None,
            })
            .unwrap(),
        ));
        let (mut watch, _) = timeout(Duration::from_secs(30), opening)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let lines = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|record| record.target == "subc" && record.message.contains(module))
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].level, tracing::Level::INFO);
        assert!(lines[0].message.starts_with(&format!(
            "slow request from a peer activity=\"watch open\" module_name={module} operation=watch_op surface=management peer_id={} ",
            peer.fingerprint()
        )));
        let call_ms: u128 = lines[0]
            .message
            .split_whitespace()
            .find_map(|field| {
                field
                    .strip_prefix("call_ms=")
                    .and_then(|value| value.parse().ok())
            })
            .unwrap();
        assert!(
            call_ms >= 1000,
            "route.open belongs to the SDK stage: {}",
            lines[0].message
        );
        assert!(!lines[0].message.contains("private request"));
        let mark = crate::rdv_control::install_test_logger();
        let (mut fast_watch, _) = routes
            .subscribe(module, "watch_op", vec![], None)
            .await
            .unwrap();
        assert!(!crate::rdv_control::test_records_since(mark)
            .iter()
            .any(|record| record.target == "subc" && record.message.contains(module)));
        watch.unsubscribe();
        fast_watch.unsubscribe();
    }

    #[tokio::test]
    async fn vault_approver_framed_calls_use_the_same_operation_and_class_gate() {
        let inner = ConsumerDispatchShared::disconnected();
        inner.set_scripted_outcome(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        });
        for (class, method, allowed) in [
            ("phone", "secret.deposit", true),
            ("phone", "secret.read", false),
            ("app", "secret.deposit", true),
            ("app", "secret.read", false),
            ("sim", "secret.deposit", false),
            ("computer", "secret.deposit", false),
            ("unknown", "secret.deposit", false),
        ] {
            let dispatch = PeerDispatch::new(
                Arc::clone(&inner),
                BindIdentity::new(format!("fed-{class}:abc"), "test"),
            );
            let body = subc_protocol::framed_body::encode(
                &serde_json::json!({"method":method,"params":{}}),
                b"sealed secret",
            )
            .unwrap();
            let outcome = dispatch
                .call(
                    &fed_core::frame::EffectRef {
                        incarnation: "test".into(),
                        seq: 1,
                    },
                    "claustrum",
                    CallSurfaceKind::Management,
                    body,
                    true,
                )
                .await;
            if allowed {
                assert!(matches!(outcome, DispatchOutcome::Response { .. }));
            } else {
                assert!(matches!(outcome, DispatchOutcome::NotExposed));
            }
        }
        assert_eq!(inner.dispatched_calls(), 2);
    }

    #[tokio::test]
    async fn phone_vault_unlisted_operation_never_reaches_dispatch() {
        let inner = ConsumerDispatchShared::disconnected();
        inner.set_scripted_outcome(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        });
        let dispatch = PeerDispatch::new(
            Arc::clone(&inner),
            BindIdentity::new("fed-phone:abc", "test"),
        );
        assert!(matches!(
            dispatch
                .call(
                    &fed_core::frame::EffectRef {
                        incarnation: "test".into(),
                        seq: 1
                    },
                    "claustrum",
                    CallSurfaceKind::Management,
                    br#"{"method":"secret.read","params":{}}"#.to_vec(),
                    false,
                )
                .await,
            DispatchOutcome::NotExposed
        ));
        assert_eq!(inner.dispatched_calls(), 0);
    }

    #[tokio::test]
    async fn phone_vault_tools_never_reach_dispatch_for_any_class() {
        let inner = ConsumerDispatchShared::disconnected();
        inner.set_scripted_outcome(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        });
        for class in ["phone", "computer", "sim", "unknown"] {
            let dispatch = PeerDispatch::new(
                Arc::clone(&inner),
                BindIdentity::new(format!("fed-{class}:abc"), "test"),
            );
            assert!(!dispatch.permits_call("claustrum", CallSurfaceKind::Tool, "secret.deposit"));
            assert!(matches!(
                dispatch
                    .call(
                        &fed_core::frame::EffectRef {
                            incarnation: "test".into(),
                            seq: 1
                        },
                        "claustrum",
                        CallSurfaceKind::Tool,
                        br#"{"name":"secret.deposit","arguments":{}}"#.to_vec(),
                        false,
                    )
                    .await,
                DispatchOutcome::NotExposed
            ));
        }
        assert_eq!(inner.dispatched_calls(), 0);
    }

    #[tokio::test]
    async fn consumed_routes_require_computer_harness_before_any_module_send() {
        let inner = ConsumerDispatchShared::disconnected();
        inner.set_scripted_outcome(DispatchOutcome::Response {
            body: vec![],
            binary: false,
        });
        for harness in [
            "",
            "fed",
            "callosum-self",
            "fed-phone:abc",
            "fed-sim:abc",
            "fed-unknown:abc",
        ] {
            let identity = BindIdentity::new(harness, "test");
            let dispatch = PeerDispatch::new(Arc::clone(&inner), identity.clone());
            let routes =
                PeerWatchRoutes::new(Arc::clone(&inner), Arc::new(move || identity.clone()));
            assert!(!dispatch.permits_module("claustrum"));
            assert!(!routes.permits_module("claustrum"));
            assert!(matches!(
                dispatch
                    .call(
                        &fed_core::frame::EffectRef {
                            incarnation: "test".into(),
                            seq: 1
                        },
                        "claustrum",
                        CallSurfaceKind::Management,
                        br#"{"method":"secret.unlisted","params":{}}"#.to_vec(),
                        false
                    )
                    .await,
                DispatchOutcome::NotExposed
            ));
            assert!(
                matches!(routes.subscribe("claustrum", "watch", vec![], Some("computer")).await, Err(code) if code == "fed_not_exposed")
            );
            assert_eq!(inner.dispatched_calls(), 0);
            assert!(dispatch.permits_module("messages"));
        }
        let identity = BindIdentity::new("fed-computer:abc", "test");
        let dispatch = PeerDispatch::new(Arc::clone(&inner), identity);
        assert!(dispatch.permits_module("claustrum"));
        assert!(matches!(
            dispatch
                .call(
                    &fed_core::frame::EffectRef {
                        incarnation: "test".into(),
                        seq: 2
                    },
                    "claustrum",
                    CallSurfaceKind::Management,
                    br#"{"method":"secret.unlisted","params":{}}"#.to_vec(),
                    false
                )
                .await,
            DispatchOutcome::Response { .. }
        ));
        assert_eq!(inner.dispatched_calls(), 1);
    }
}
/// A daemon stand-in on a real loopback socket, for tests that need the real
/// SDK consumer between callosum and a module: it authenticates the
/// consumer, answers `route.open` and `Ping`, hands every other frame the
/// consumer sends to the test, and writes whatever frames the test gives it.
///
/// Its tests `include!` whole test files into `forwarder.rs` and
/// `subscription.rs`, so a `#[cfg(test)]` gate here would leave those files
/// unable to name the stand-in. It is gated on the feature the integration
/// tests turn on instead, and a production build compiles none of it.
///
/// The whole tree has to be the feature, not `#[cfg(any(test, feature))]`: a
/// test file that `include!`s the stand-in only compiles under that feature,
/// so no test can call it without turning the feature on.
#[cfg(feature = "fault-hooks")]
#[allow(dead_code)]
pub mod scripted_daemon {
    use std::{path::PathBuf, sync::Arc, time::Duration};

    use subc_control::{ClientControlRequest, ClientControlResponse};
    use subc_protocol::{Flags, Frame, FrameType, Priority};
    use subc_transport::{connection_file, read_frame, write_frame};
    use tokio::sync::mpsc;

    use super::ConsumerDispatchShared;

    type OutgoingFrame = (Frame, Option<tokio::sync::oneshot::Sender<()>>);

    const KEY: [u8; connection_file::MIN_KEY_LEN] = [7; connection_file::MIN_KEY_LEN];
    const DAEMON_ID: [u8; connection_file::DAEMON_ID_LEN] = [0; connection_file::DAEMON_ID_LEN];
    /// The first route channel this stand-in hands out; later opens count up.
    pub(crate) const FIRST_ROUTE_CHANNEL: u16 = 5;
    pub(crate) const ROUTE_EPOCH: u32 = 1;

    #[cfg(test)]
    pub(crate) async fn register_module<H: subc_client_rs::ModuleHandler>(
        dir: &std::path::Path,
        handler: H,
        ops: &[&str],
    ) -> (
        subc_client_rs::ModuleHandle,
        subc_client_rs::ModuleServeFuture,
        tokio::net::TcpStream,
    ) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let path = write_connection_file(dir, listener.local_addr().unwrap(), "0.58.3");
        let manifest =
            subc_protocol::manifest::ModuleManifest::builder("callosum", "1.0.0").build();
        let (module, stream) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                subc_client_rs::serve_with_handle(&path, manifest, handler),
                async {
                    let mut stream = authenticated(&listener).await;
                    let hello = read_frame(&mut stream).await.unwrap().unwrap();
                    assert_eq!(hello.header.ty, FrameType::Hello);
                    let body = serde_json::to_vec(&subc_protocol::ModuleHelloAckBody {
                        resume_token: None,
                        negotiated_ver: subc_protocol::PROTOCOL_VERSION,
                        subc_ops: ops.iter().map(|op| (*op).to_owned()).collect(),
                        subc_capabilities: Vec::new(),
                        storage: None,
                        machine_id: None,
                    })
                    .unwrap();
                    write_frame(
                        &mut stream,
                        &reply(FrameType::HelloAck, 0, 0, hello.header.corr, body),
                    )
                    .await
                    .unwrap();
                    stream
                }
            )
        })
        .await
        .unwrap();
        let (handle, serve) = module.unwrap();
        (handle, serve, stream)
    }

    pub struct ScriptedDaemon {
        received: mpsc::UnboundedReceiver<Frame>,
        send: mpsc::UnboundedSender<OutgoingFrame>,
        dir: PathBuf,
    }

    impl Drop for ScriptedDaemon {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Start the stand-in and connect a real consumer dispatch to it.
    pub async fn start(label: &str) -> (Arc<ConsumerDispatchShared>, ScriptedDaemon) {
        start_with_route_opens(label, true).await
    }

    /// Let the test answer route opens so it can drive restart refusals and recovery.
    pub(crate) async fn start_with_manual_route_opens(
        label: &str,
    ) -> (Arc<ConsumerDispatchShared>, ScriptedDaemon) {
        start_with_version(label, false, "0.39.0").await
    }

    pub(crate) async fn start_pin_capable(
        label: &str,
        accept_route_opens: bool,
    ) -> (Arc<ConsumerDispatchShared>, ScriptedDaemon) {
        start_with_pin_capability(label, accept_route_opens, true).await
    }

    pub(crate) async fn start_with_pin_capability(
        label: &str,
        accept_route_opens: bool,
        target_pins: bool,
    ) -> (Arc<ConsumerDispatchShared>, ScriptedDaemon) {
        let version = if target_pins { "0.58.3" } else { "0.39.0" };
        start_with_capabilities(label, accept_route_opens, version, Some(target_pins), None).await
    }

    /// Delay only the SDK connection's first description past its probe
    /// deadline. The separate startup probe and later descriptions still answer.
    pub(crate) async fn start_with_slow_pin_answer(
        label: &str,
    ) -> (
        Arc<ConsumerDispatchShared>,
        ScriptedDaemon,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (answered, answer) = tokio::sync::oneshot::channel();
        let (dispatch, daemon) =
            start_with_capabilities(label, false, "0.58.3", Some(true), Some(answered)).await;
        (dispatch, daemon, answer)
    }

    async fn start_with_route_opens(
        label: &str,
        accept_route_opens: bool,
    ) -> (Arc<ConsumerDispatchShared>, ScriptedDaemon) {
        start_with_version(label, accept_route_opens, "0.39.0").await
    }

    /// Select the connection-file version to exercise the SDK's trust gate.
    pub(crate) async fn start_with_version(
        label: &str,
        accept_route_opens: bool,
        daemon_version: &str,
    ) -> (Arc<ConsumerDispatchShared>, ScriptedDaemon) {
        start_with_capabilities(label, accept_route_opens, daemon_version, None, None).await
    }

    async fn start_with_capabilities(
        label: &str,
        accept_route_opens: bool,
        daemon_version: &str,
        target_pins: Option<bool>,
        mut slow_answer: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> (Arc<ConsumerDispatchShared>, ScriptedDaemon) {
        static NEXT_DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "fed-scripted-daemon-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let connection_path = write_connection_file(&dir, address, daemon_version);

        let (received_tx, received) = mpsc::unbounded_channel();
        let (send, mut outgoing) = mpsc::unbounded_channel::<OutgoingFrame>();
        let replies = send.clone();
        tokio::spawn(async move {
            let stream = authenticated(&listener).await;
            if let Some(supported) = target_pins {
                // Startup probes on a separate control connection; the SDK
                // later queries capabilities for its own route writer.
                tokio::spawn(async move {
                    let mut probe = authenticated(&listener).await;
                    let request = read_frame(&mut probe).await.unwrap().unwrap();
                    let response =
                        server_description(&request, supported).expect("startup server.describe");
                    write_frame(&mut probe, &response).await.unwrap();
                });
            }
            let (mut reader, mut writer) = stream.into_split();
            tokio::spawn(async move {
                while let Some((frame, written)) = outgoing.recv().await {
                    if write_frame(&mut writer, &frame).await.is_err() {
                        return;
                    }
                    if let Some(written) = written {
                        let _ = written.send(());
                    }
                }
            });
            let mut next_channel = FIRST_ROUTE_CHANNEL;
            while let Ok(Some(frame)) = read_frame(&mut reader).await {
                let header = frame.header;
                if header.channel == 0 && header.ty == FrameType::Ping {
                    let pong = reply(FrameType::Pong, 0, 0, header.corr, Vec::new());
                    let _ = replies.send((pong, None));
                    continue;
                }
                if let Some(description) = server_description(&frame, target_pins.unwrap_or(false))
                {
                    let written = slow_answer.take();
                    if written.is_some() {
                        tokio::time::sleep(Duration::from_millis(2500)).await;
                    }
                    let _ = replies.send((description, written));
                    continue;
                }
                if accept_route_opens && header.channel == 0 && header.ty == FrameType::Request {
                    if let Ok(ClientControlRequest::RouteOpen { .. }) =
                        serde_json::from_slice::<ClientControlRequest>(&frame.body)
                    {
                        let body = serde_json::to_vec(&ClientControlResponse::RouteOpen {
                            route_channel: next_channel,
                            route_epoch: ROUTE_EPOCH,
                            request_window: None,
                            watch_window: None,
                        })
                        .unwrap();
                        next_channel += 1;
                        let _ = replies
                            .send((reply(FrameType::Response, 0, 0, header.corr, body), None));
                        continue;
                    }
                }
                let _ = received_tx.send(frame);
            }
        });

        let dispatch = tokio::time::timeout(
            Duration::from_secs(30),
            ConsumerDispatchShared::connect(&connection_path),
        )
        .await
        .expect("the scripted daemon connection does not hang")
        .expect("the consumer connects to the scripted daemon");
        if target_pins.is_some() {
            dispatch
                .initialize_target_pins(&super::CatalogClient::new(&connection_path))
                .await;
        }
        (
            dispatch,
            ScriptedDaemon {
                received,
                send,
                dir,
            },
        )
    }

    async fn authenticated(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
        let (mut stream, _) = listener.accept().await.unwrap();
        subc_transport::authenticate_server(
            &mut stream,
            &KEY,
            &DAEMON_ID,
            "test",
            // A hang guard only: on a loaded build server the consumer's
            // half of the handshake can take seconds to be scheduled.
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        stream
    }

    /// Answer the SDK's capability probe without exposing it as a module call.
    fn server_description(request: &Frame, target_pins: bool) -> Option<Frame> {
        if request.header.channel != 0
            || request.header.ty != FrameType::Request
            || !matches!(
                serde_json::from_slice::<ClientControlRequest>(&request.body),
                Ok(ClientControlRequest::ServerDescribe {})
            )
        {
            return None;
        }
        // Model both pin-capable and legacy daemons without routing the SDK's
        // capability probe through the test's module-request queue.
        let body = serde_json::to_vec(&ClientControlResponse::ServerDescribe {
            protocol_ver: subc_protocol::PROTOCOL_VERSION,
            subc_ops: vec!["server.describe".into(), "route.open".into()],
            capabilities: target_pins
                .then(|| super::ROUTE_OPEN_EXPECT_TARGET_CAPABILITY.to_owned())
                .into_iter()
                .collect(),
            connected_clients: 1,
            counters: None,
            build_git_sha: None,
            build_lock_digest: None,
            capability_requirements: Vec::new(),
            machine_id: None,
            config_path: None,
            pid: None,
            uptime_ms: None,
            disk: None,
        })
        .unwrap();
        Some(reply(FrameType::Response, 0, 0, request.header.corr, body))
    }

    /// A connection file for a daemon that drops its first connection without
    /// describing itself, and answers the second with pin support.
    #[cfg(test)]
    pub(crate) async fn describes_on_second_connection(dir: &std::path::Path) -> PathBuf {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let path = write_connection_file(dir, listener.local_addr().unwrap(), "0.58.3");
        tokio::spawn(async move {
            drop(authenticated(&listener).await);
            let mut stream = authenticated(&listener).await;
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            let response = server_description(&request, true).expect("server.describe");
            write_frame(&mut stream, &response).await.unwrap();
        });
        path
    }

    fn write_connection_file(
        dir: &std::path::Path,
        address: std::net::SocketAddr,
        daemon_version: &str,
    ) -> PathBuf {
        let path = dir.join("connection.json");
        connection_file::write_atomic(
            &path,
            &connection_file::ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: Some(subc_protocol::PROTOCOL_VERSION),
                endpoints: vec![connection_file::Endpoint {
                    host: address.ip().to_string(),
                    port: address.port(),
                }],
                key: KEY.to_vec(),
                daemon_id: DAEMON_ID,
                pid: std::process::id(),
                daemon_ver: daemon_version.to_string(),
            },
        )
        .unwrap();
        path
    }

    /// A frame as the daemon would write it.
    pub fn reply(ty: FrameType, channel: u16, epoch: u32, corr: u64, body: Vec<u8>) -> Frame {
        Frame::build(
            ty,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            corr,
            body,
        )
        .unwrap()
    }

    impl ScriptedDaemon {
        /// The next frame the consumer sent of type `ty`, skipping others.
        pub async fn next_of(&mut self, ty: FrameType) -> Frame {
            self.next_of_within(ty, Duration::from_secs(30)).await
        }

        pub(crate) async fn next_of_within(&mut self, ty: FrameType, limit: Duration) -> Frame {
            tokio::time::timeout(limit, async {
                loop {
                    let frame = self
                        .received
                        .recv()
                        .await
                        .expect("the scripted daemon's connection closed");
                    if frame.header.ty == ty {
                        return frame;
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("the consumer sent no {ty:?} frame"))
        }

        /// The next frame the consumer sent whose type is one of `types`,
        /// skipping others. Unlike [`Self::next_of`], it shows which of
        /// several kinds of frame came first.
        pub(crate) async fn next_of_any(&mut self, types: &[FrameType]) -> Frame {
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    let frame = self
                        .received
                        .recv()
                        .await
                        .expect("the scripted daemon's connection closed");
                    if types.contains(&frame.header.ty) {
                        return frame;
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("the consumer sent none of {types:?}"))
        }

        /// Write `frame` to the consumer.
        pub fn send(&self, frame: Frame) {
            self.send
                .send((frame, None))
                .expect("the scripted daemon's writer is gone");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[tokio::test]
    async fn pinned_call_reaches_module_after_a_slow_pin_answer() {
        let (dispatch, mut daemon, late_answer) =
            scripted_daemon::start_with_slow_pin_answer("slow-pin-answer").await;
        assert!(dispatch.supports_target_pins());
        let peer = PeerDispatch::new(Arc::clone(&dispatch), BindIdentity::new("fed", "slow"));
        let pin = RouteTargetPin {
            incarnation: "daemon".into(),
            spawn: 1,
        };
        let body = br#"{"name":"read","arguments":{}}"#;
        let call = |seq| {
            let prepared = crate::forwarder::PreparedDispatch {
                relay_target: Some(RelayTarget::Pinned(pin.clone())),
                ..Default::default()
            };
            let peer = &peer;
            async move {
                peer.call_prepared(
                    &fed_core::frame::EffectRef {
                        incarnation: "test".into(),
                        seq,
                    },
                    "stub",
                    "read",
                    CallSurfaceKind::Tool,
                    body.to_vec(),
                    false,
                    prepared,
                )
                .await
            }
        };

        let first = timeout(Duration::from_secs(30), call(1)).await.unwrap();
        assert!(
            matches!(first, DispatchOutcome::NotDispatched(..)),
            "{first:?}"
        );
        timeout(Duration::from_secs(30), late_answer)
            .await
            .expect("the first description is written after its deadline")
            .unwrap();

        let second = call(2);
        tokio::pin!(second);
        let open = tokio::select! {
            frame = daemon.next_of(FrameType::Request) => frame,
            outcome = &mut second => panic!("the next pinned call did not open a route: {outcome:?}"),
        };
        assert_eq!(open.header.channel, 0);
        let open_body: serde_json::Value = serde_json::from_slice(&open.body).unwrap();
        assert_eq!(open_body["op"], "route.open");
        assert_eq!(
            open_body["expect_target"],
            serde_json::to_value(pin).unwrap()
        );
        let channel = scripted_daemon::FIRST_ROUTE_CHANNEL;
        let epoch = scripted_daemon::ROUTE_EPOCH;
        daemon.send(scripted_daemon::reply(
            FrameType::Response,
            0,
            0,
            open.header.corr,
            serde_json::to_vec(&subc_control::ClientControlResponse::RouteOpen {
                route_channel: channel,
                route_epoch: epoch,
                request_window: None,
                watch_window: None,
            })
            .unwrap(),
        ));
        let request = tokio::select! {
            frame = daemon.next_of(FrameType::Request) => frame,
            outcome = &mut second => panic!("the next pinned call did not reach the module: {outcome:?}"),
        };
        assert_eq!(request.header.channel, channel);
        assert_eq!(request.body, body);
        daemon.send(scripted_daemon::reply(
            FrameType::Response,
            channel,
            epoch,
            request.header.corr,
            b"{}".to_vec(),
        ));
        let outcome = timeout(Duration::from_secs(30), second).await.unwrap();
        assert!(
            matches!(outcome, DispatchOutcome::Response { .. }),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_startup_pin_probe_is_retried_until_the_daemon_answers() {
        let dir = std::env::temp_dir().join(format!("fed-pin-retry-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let catalog =
            CatalogClient::new(&scripted_daemon::describes_on_second_connection(&dir).await);
        let dispatch = ConsumerDispatchShared::disconnected();
        assert!(!dispatch.initialize_target_pins(&catalog).await);
        assert!(!dispatch.supports_target_pins());
        timeout(
            Duration::from_secs(30),
            dispatch.retry_target_pins(&catalog),
        )
        .await
        .expect("the retry stops once the daemon answers");
        assert!(dispatch.supports_target_pins());
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn scripted_daemon_describes_before_manual_route_open() {
        let (dispatch, mut daemon) =
            scripted_daemon::start_with_manual_route_opens("describe-before-open").await;
        let call = tokio::spawn(async move {
            dispatch
                .call_management("describe-test", b"{}".to_vec(), Duration::from_secs(30))
                .await
        });
        let open = daemon.next_of(FrameType::Request).await;
        assert_eq!(open.header.channel, 0);
        assert!(
            matches!(
                serde_json::from_slice::<ClientControlRequest>(&open.body).unwrap(),
                ClientControlRequest::RouteOpen { .. }
            ),
            "the daemon answers server.describe before exposing route.open: {:?}",
            String::from_utf8_lossy(&open.body)
        );
        daemon.send(scripted_daemon::reply(
            FrameType::Error,
            0,
            0,
            open.header.corr,
            br#"{"code":"module_removed","message":"no such module"}"#.to_vec(),
        ));
        assert!(timeout(Duration::from_secs(30), call)
            .await
            .expect("the refused call does not hang")
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn federated_scope_probe_uses_server_describe_and_preserves_legacy_absence() {
        use super::*;
        let client = CatalogClient::new(Path::new("unused-connector"));
        assert!(!client.supports_call_origin());
        for capabilities in [
            vec![],
            vec![
                subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY,
                SCOPE_FEDERATED_V2_CAPABILITY,
            ],
            vec![subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY],
        ] {
            let v1 = capabilities.contains(&subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY);
            let v2 = capabilities.contains(&SCOPE_FEDERATED_V2_CAPABILITY);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_frame(&mut stream).await.unwrap().unwrap();
                assert_eq!(request.header.channel, 0);
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&request.body).unwrap(),
                    serde_json::json!({"op":"server.describe"})
                );
                let reply = Frame::build(
                    FrameType::Response,
                    Flags::new(false, Priority::Passive, false),
                    0,
                    0,
                    request.header.corr,
                    serde_json::to_vec(&serde_json::json!({
                        "op":"server.describe", "protocol_ver":subc_protocol::PROTOCOL_VERSION,
                        "subc_ops":[], "capabilities":capabilities, "connected_clients":1
                    }))
                    .unwrap(),
                )
                .unwrap();
                write_frame(&mut stream, &reply).await.unwrap();
            });
            let connector = async { TcpStream::connect(address).await.map_err(io_err) };
            assert_eq!(
                client
                    .federated_scopes_with_connector(CONTROL_TIMEOUT, connector)
                    .await
                    .unwrap(),
                v1
            );
            assert_eq!(client.supports_call_origin(), v2);
            server.await.unwrap();
        }
    }

    #[test]
    fn federated_scope_requires_daemon_advertisement_and_provider_declaration() {
        use super::*;
        use subc_protocol::{
            manifest::CapabilityDeclarations, scope::SCOPE_FEDERATED_CAPABILITY, Principal,
        };
        assert!(!has_federated_scope_capability(&[]));
        assert!(!has_federated_scope_capability(&["scope-sync/v1".into()]));
        assert!(has_federated_scope_capability(&[
            SCOPE_FEDERATED_CAPABILITY.into()
        ]));
        let legacy = CatalogEntry::new("legacy", vec![], vec![]);
        let mut declared = CatalogEntry::new("declared", vec![], vec![]);
        declared.nonce_verified = true;
        declared.capabilities = Some(CapabilityDeclarations {
            provides: vec![SCOPE_FEDERATED_CAPABILITY.into()],
            requires: vec![],
            must_never_reach: vec![],
        });
        let mut unverified = declared.clone();
        unverified.module_id = "unverified".into();
        unverified.nonce_verified = false;
        let providers = federated_provider_registrations(&[legacy, declared, unverified]);
        assert!(!providers["legacy"].declares_federated);
        assert!(providers["declared"].declares_federated);
        assert_eq!(
            providers["declared"].principal,
            Some(Principal::Reserved {
                module_id: "declared".into()
            })
        );
        assert_eq!(
            providers["unverified"].principal, None,
            "a declaration must not mint a reserved principal"
        );
    }

    #[tokio::test]
    async fn pending_or_failed_scope_describe_keeps_the_last_confirmed_capabilities() {
        use super::*;

        let client = CatalogClient::new(Path::new("unused-connector"));
        assert!(client.record_scope_capabilities(&[
            subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY.into(),
            SCOPE_FEDERATED_V2_CAPABILITY.into(),
        ]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let check = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            assert!(matches!(
                serde_json::from_slice::<ClientControlRequest>(&request.body).unwrap(),
                ClientControlRequest::ServerDescribe { .. }
            ));
            assert!(
                client.supports_call_origin(),
                "a pending describe is not a downgrade"
            );
            let reply =
                scripted_daemon::reply(FrameType::Error, 0, 0, request.header.corr, b"{}".to_vec());
            write_frame(&mut stream, &reply).await.unwrap();
        };
        let probe = client.federated_scopes_with_connector(CONTROL_TIMEOUT, async {
            TcpStream::connect(address).await.map_err(io_err)
        });
        let (result, ()) = tokio::join!(probe, check);
        assert!(result.is_err());
        assert!(
            client.supports_call_origin(),
            "a failed describe is not a downgrade"
        );
    }
    /// The delta must be per-counter and must not report a cumulative value as
    /// a fresh drop. A reader that logs `current` instead of `current.since(previous)`
    /// re-reports every historical drop on every tick, which reads as a storm
    /// that never stops and hides the one tick where something actually moved.
    ///
    /// MUTATION: return `self` from `since` and the second assertion fails.
    #[test]
    fn dropped_frame_delta_reports_only_the_increase() {
        let first = DroppedFrameCounts {
            route_frames: 3,
            pushes_no_receiver: 7,
            pushes_receiver_full: 1,
            control_pushes: 2,
        };
        assert!(!first.is_empty());
        assert_eq!(first.since(DroppedFrameCounts::default()), first);

        let second = DroppedFrameCounts {
            route_frames: 5,
            pushes_no_receiver: 7,
            pushes_receiver_full: 4,
            control_pushes: 2,
        };
        let delta = second.since(first);
        assert_eq!(
            delta,
            DroppedFrameCounts {
                route_frames: 2,
                pushes_no_receiver: 0,
                pushes_receiver_full: 3,
                control_pushes: 0,
            }
        );

        // An unchanged sample is silence, not a zero-valued report.
        assert!(second.since(second).is_empty());
    }

    /// A consumer replacement restarts the counters at zero. Wrapping
    /// subtraction would turn that into a delta near u64::MAX and fire a
    /// false alarm on every reconnect, which is exactly when an operator is
    /// already reading the log.
    ///
    /// MUTATION: change `saturating_sub` to `wrapping_sub` in `since`.
    #[test]
    fn dropped_frame_delta_treats_a_counter_reset_as_silence() {
        let before = DroppedFrameCounts {
            route_frames: 900,
            pushes_no_receiver: 12,
            pushes_receiver_full: 0,
            control_pushes: 5,
        };
        let after_reconnect = DroppedFrameCounts {
            route_frames: 0,
            pushes_no_receiver: 0,
            pushes_receiver_full: 0,
            control_pushes: 0,
        };
        assert!(after_reconnect.since(before).is_empty());
    }

    fn route_frames(route_frames: u64) -> DroppedFrameCounts {
        DroppedFrameCounts {
            route_frames,
            ..DroppedFrameCounts::default()
        }
    }

    fn levels(report: &DroppedFrameReport) -> Vec<tracing::Level> {
        let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::DEBUG);
        log.during(|| crate::runtime::log_dropped_frames(report));
        log.records()
            .into_iter()
            .map(|record| record.level)
            .collect()
    }

    /// A route frame dropped in the same poll period as a route ending is a
    /// frame that was in flight when the route closed: DEBUG, never WARN.
    #[test]
    fn route_frames_dropped_with_a_route_ending_are_late_and_debug_only() {
        let mut watch = DroppedFrameWatch::new(route_frames(0), 0);
        let report = watch.sample(route_frames(3), 1);
        assert_eq!(report.late_route_frames, 3);
        assert_eq!(report.unexplained_route_frames, 0);
        assert_eq!(report.route_endings, 1);
        assert_eq!(levels(&report), vec![tracing::Level::DEBUG]);
    }

    /// A frame sent just before a route closed can arrive after the next
    /// sample, so an ending in the previous period still explains it.
    #[test]
    fn a_route_ending_in_the_previous_period_still_explains_route_frames() {
        let mut watch = DroppedFrameWatch::new(route_frames(0), 0);
        assert_eq!(
            watch.sample(route_frames(0), 2),
            DroppedFrameReport {
                route_endings: 2,
                ..DroppedFrameReport::default()
            }
        );
        let report = watch.sample(route_frames(1), 2);
        assert_eq!(report.late_route_frames, 1);
        assert_eq!(report.unexplained_route_frames, 0);
        assert_eq!(levels(&report), vec![tracing::Level::DEBUG]);
    }

    /// Route frames with no route ending in this period or the one before
    /// have no known source and stay WARN; an ending two periods back does not
    /// explain them.
    #[test]
    fn route_frames_with_no_recent_route_ending_are_unexplained_and_warn() {
        let mut watch = DroppedFrameWatch::new(route_frames(0), 0);
        let report = watch.sample(route_frames(1), 0);
        assert_eq!(report.late_route_frames, 0);
        assert_eq!(report.unexplained_route_frames, 1);
        assert_eq!(levels(&report), vec![tracing::Level::WARN]);

        let mut watch = DroppedFrameWatch::new(route_frames(0), 0);
        watch.sample(route_frames(0), 1);
        watch.sample(route_frames(0), 1);
        let report = watch.sample(route_frames(2), 1);
        assert_eq!(report.unexplained_route_frames, 2);
        assert_eq!(report.late_route_frames, 0);
    }

    /// A route ending explains route frames only. A push dropped on a live
    /// route is output a caller went without, so it stays WARN whatever
    /// routes ended around it.
    #[test]
    fn dropped_pushes_warn_even_beside_a_route_ending() {
        let mut watch = DroppedFrameWatch::new(DroppedFrameCounts::default(), 0);
        let report = watch.sample(
            DroppedFrameCounts {
                pushes_no_receiver: 1,
                ..DroppedFrameCounts::default()
            },
            1,
        );
        assert_eq!(report.pushes_no_receiver, 1);
        assert_eq!(levels(&report), vec![tracing::Level::WARN]);
        let quiet = watch.sample(
            DroppedFrameCounts {
                pushes_no_receiver: 1,
                ..DroppedFrameCounts::default()
            },
            1,
        );
        assert!(levels(&quiet).is_empty());
    }

    /// Through the real SDK: a frame on a route channel the consumer never
    /// opened is counted as a dropped route frame, and with no route ending
    /// to explain it the report keeps its WARN.
    #[tokio::test]
    async fn a_frame_on_a_route_nobody_opened_is_an_unexplained_warning() {
        let (dispatch, daemon) = scripted_daemon::start("unknown-route").await;
        let mut watch =
            DroppedFrameWatch::new(dispatch.dropped_frame_counts(), dispatch.route_endings());
        daemon.send(scripted_daemon::reply(
            FrameType::StreamData,
            9,
            scripted_daemon::ROUTE_EPOCH,
            1,
            b"{}".to_vec(),
        ));
        timeout(Duration::from_secs(30), async {
            while dispatch.dropped_frame_counts().route_frames == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the SDK counts the frame as a dropped route frame");
        let report = watch.sample(dispatch.dropped_frame_counts(), dispatch.route_endings());
        assert_eq!(report.unexplained_route_frames, 1);
        assert_eq!(report.late_route_frames, 0);
        assert_eq!(levels(&report), vec![tracing::Level::WARN]);
    }

    /// Through the real SDK, a module-wide undrained close stays INFO when
    /// callosum has no request on any of the channels in the notice.
    #[tokio::test]
    async fn route_closed_with_module_wide_loss_is_info_when_callosum_has_no_request() {
        let mark = crate::rdv_control::install_test_logger();
        let (dispatch, daemon) = scripted_daemon::start("route-closed-no-callosum-request").await;
        dispatch.spawn_control_push_logger();
        let marker = "route-closed-module-wide-drain-91937";
        let closed = json!({
            "abandoned": 2,
            "channels": [5],
            "drained": false,
            "module_id": "callosum",
            "op": "route.closed",
            "reason": marker,
            "terminal": false
        });
        daemon.send(scripted_daemon::reply(
            FrameType::Push,
            0,
            0,
            0,
            serde_json::to_vec(&closed).unwrap(),
        ));
        let record = tokio::time::timeout(Duration::from_secs(30), async {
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
        .expect("the route.closed notice is logged");
        assert_eq!(record.level, tracing::Level::INFO);
        assert!(record.message.contains(r#"\"drained\":false"#));
        assert!(record.message.contains(r#"\"abandoned\":2"#));
    }

    #[tokio::test]
    async fn route_closed_after_an_ended_subscription_stays_info() {
        let mark = crate::rdv_control::install_test_logger();
        let (dispatch, mut daemon) =
            scripted_daemon::start("route-closed-after-ended-subscription").await;
        dispatch.spawn_control_push_logger();
        let mut subscription = timeout(
            Duration::from_secs(30),
            dispatch.subscribe_management(
                "subc-ended-watch-test",
                own_key_bind_identity(),
                b"{}".to_vec(),
                None,
                None,
                None,
                &tokio_util::sync::CancellationToken::new(),
                &mut PeerDispatchTimings::new(),
            ),
        )
        .await
        .expect("the scripted management subscription does not hang")
        .expect("the scripted management subscription opens");
        let request = daemon.next_of(FrameType::Request).await;
        daemon.send(scripted_daemon::reply(
            FrameType::StreamEnd,
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            Vec::new(),
        ));
        assert!(matches!(
            timeout(Duration::from_secs(30), subscription.closed())
                .await
                .expect("the scripted management subscription ends"),
            crate::subscription::ModuleWatchEnd::Completed
        ));
        drop(subscription);

        let marker = "route-closed-after-ended-watch-621044";
        let closed = json!({
            "abandoned": 0,
            "channels": [request.header.channel],
            "drained": false,
            "module_id": "subc-ended-watch-test",
            "op": "route.closed",
            "reason": "restart",
            "terminal": false,
            "test_marker": marker
        });
        daemon.send(scripted_daemon::reply(
            FrameType::Push,
            0,
            0,
            0,
            serde_json::to_vec(&closed).unwrap(),
        ));
        let record = tokio::time::timeout(Duration::from_secs(30), async {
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
        .expect("the route.closed notice is logged after the subscription end");
        assert_eq!(record.level, tracing::Level::INFO);
    }

    #[tokio::test]
    async fn a_daemon_route_closed_notice_explains_a_late_route_frame() {
        let (dispatch, daemon) = scripted_daemon::start("route-closed").await;
        dispatch.spawn_control_push_logger();
        let mut watch =
            DroppedFrameWatch::new(dispatch.dropped_frame_counts(), dispatch.route_endings());
        // Shape of a live prefrontal restart notice.
        let closed = json!({
            "abandoned": 0,
            "channels": [5],
            "drained": true,
            "module_id": "prefrontal",
            "op": "route.closed",
            "reason": "restart",
            "terminal": false
        });
        daemon.send(scripted_daemon::reply(
            FrameType::Push,
            0,
            0,
            0,
            serde_json::to_vec(&closed).unwrap(),
        ));
        daemon.send(scripted_daemon::reply(
            FrameType::StreamEnd,
            5,
            scripted_daemon::ROUTE_EPOCH,
            1,
            Vec::new(),
        ));
        timeout(Duration::from_secs(30), async {
            while dispatch.dropped_frame_counts().route_frames == 0 || dispatch.route_endings() == 0
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the notice is counted as an ending and the frame as dropped");
        assert_eq!(dispatch.route_endings(), 1);
        let report = watch.sample(dispatch.dropped_frame_counts(), dispatch.route_endings());
        assert_eq!(report.late_route_frames, 1);
        assert_eq!(report.unexplained_route_frames, 0);
        assert_eq!(levels(&report), vec![tracing::Level::DEBUG]);
    }
    use super::*;
    use serde_json::json;

    /// Every SDK failure lands on the RIGHT side of the exactly-once boundary.
    ///
    /// This mapping is the serving half of exactly-once. `NotDispatched`
    /// asserts PROVEN NON-EXECUTION -- the origin settles `not_sent` and is
    /// free to retry -- while `Ambiguous` admits the module may have run and
    /// forces reconciliation. So a swapped arm is a double execution or an
    /// abandoned mutation, not a wrong log line.
    ///
    /// Each case is asserted by its own name rather than as a group, because
    /// the failure that matters is one arm drifting to a plausible-looking
    /// sibling. Effect-collapse found all three unfenced before the mapping was
    /// extracted from the dispatch body.
    #[test]
    fn sdk_failures_map_to_the_correct_side_of_the_exactly_once_boundary() {
        let io = || {
            Box::new(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "module is down",
            )) as Box<dyn std::error::Error + Send + Sync>
        };

        // A NotSent built outside the SDK has no typed whole-call proof.
        assert!(
            matches!(
                classify_call_error(CallError::NotSent(io())),
                DispatchOutcome::Ambiguous(_)
            ),
            "an untyped NotSent must never authorize a mutation retry"
        );

        // OutcomeUnknown: the body WAS accepted by the writer path. The module
        // may have executed, so this must never claim non-execution.
        assert!(
            matches!(
                classify_call_error(CallError::OutcomeUnknown(io())),
                DispatchOutcome::Ambiguous(_)
            ),
            "OutcomeUnknown means the request reached the writer path; \
             classifying it Unavailable would tell the origin a possibly-executed \
             mutation never ran, which is the double-execution direction"
        );

        assert!(matches!(
            classify_call_error(CallError::RouteDead(Box::new(
                subc_protocol::ErrorBody::new("unknown_channel", "route died"),
            ))),
            DispatchOutcome::Ambiguous(_)
        ));

        // A module's own typed error is a definitive answer and relays verbatim.
        assert!(matches!(
            classify_call_error(CallError::Module(subc_protocol::ErrorBody::new(
                "tool_failed".to_string(),
                "the tool refused".to_string(),
            ))),
            DispatchOutcome::ModuleError(_)
        ));

        // Backpressure cannot occur on a unary call; it is a local invariant
        // breach rather than a statement about execution.
        assert!(matches!(
            classify_call_error(CallError::SubscriptionBackpressure(io())),
            DispatchOutcome::Internal(_)
        ));

        // RouteHandle construction is SDK-private; managed calls normalize a
        // stale handle after a sent attempt into NotSent with the whole-call bit.
    }

    /// The daemon refuses these before it forwards anything, so the call never ran.
    /// A daemon that is too old says nothing about whether it forwarded the call.
    #[test]
    fn capability_errors_prove_not_sent_and_an_old_daemon_does_not() {
        for error in [
            CallError::CapabilityUnprovided {
                capability: "required-capability".to_string(),
            },
            CallError::CapabilityAmbiguous {
                capability: "required-capability".to_string(),
                claimants: vec!["first-provider".to_string(), "second-provider".to_string()],
            },
            CallError::InvalidCapabilityIdentifier {
                capability: "invalid capability".to_string(),
            },
        ] {
            let case = format!("{error:?}");
            assert!(
                matches!(
                    classify_call_error(error),
                    DispatchOutcome::NotDispatched(..)
                ),
                "{case}"
            );
        }
        assert!(matches!(
            classify_call_error(CallError::DaemonTooOld {
                daemon_ver: "0.38.0".to_string(),
            }),
            DispatchOutcome::Ambiguous(message) if message.contains("daemon_too_old")
        ));
    }

    // The host-refusal hint tests below call `host_refusal_hint` on an
    // `ErrorBody` directly. The SDK keeps the refusal wrapper
    // (`RouteOpenRefused`) and its constructor private, so a `CallError`
    // carrying a refusal cannot be built outside subc-client-rs; the body the
    // SDK hands back through `route_open_refusal` is the nearest public seam.
    fn refusal(
        code: &str,
        message: &str,
        detail: Option<serde_json::Value>,
    ) -> subc_protocol::ErrorBody {
        subc_protocol::ErrorBody {
            code: code.to_string(),
            message: message.to_string(),
            detail,
        }
    }

    #[test]
    fn warming_on_an_unprovided_capability_hints_the_reason_without_the_capability_or_message() {
        let body = refusal(
            subc_protocol::error_codes::MODULE_WARMING,
            "module secret-vault is waiting on /Users/alice/.config/vault.sock",
            Some(json!({
                "reason": NotReadyReason::REQUIRED_CAPABILITY_UNPROVIDED,
                "capability": "acme.private_vault_v7",
            })),
        );
        let hint = host_refusal_hint(&body).expect("module_warming is a hinted refusal");
        assert_eq!(
            hint,
            HostRefusalHint {
                host_refusal: HostRefusalCode::ModuleWarming,
                host_reason: Some(HostRefusalReason::RequiredCapabilityUnprovided),
            }
        );
        let wire = String::from_utf8(crate::forwarder::target_unavailable_error_body(Some(&hint)))
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(
            parsed["detail"],
            json!({
                "host_refusal": "module_warming",
                "host_reason": "required_capability_unprovided",
            })
        );
        for leaked in [
            "acme.private_vault_v7",
            "/Users",
            "secret-vault",
            "capability\"",
        ] {
            assert!(
                !wire.contains(leaked),
                "host refusal detail leaked {leaked:?} over the wire: {wire}"
            );
        }
    }

    #[test]
    fn declared_not_ready_is_a_named_reason() {
        let body = refusal(
            subc_protocol::error_codes::MODULE_WARMING,
            "not ready",
            Some(json!({ "reason": NotReadyReason::DECLARED_NOT_READY })),
        );
        assert_eq!(
            host_refusal_hint(&body).and_then(|hint| hint.host_reason),
            Some(HostRefusalReason::DeclaredNotReady)
        );
    }

    #[test]
    fn warming_with_an_unknown_reason_keeps_the_code_and_drops_the_reason() {
        let body = refusal(
            subc_protocol::error_codes::MODULE_WARMING,
            "warming",
            Some(json!({ "reason": "some_future_reason" })),
        );
        assert_eq!(
            host_refusal_hint(&body),
            Some(HostRefusalHint {
                host_refusal: HostRefusalCode::ModuleWarming,
                host_reason: None,
            })
        );
    }

    #[test]
    fn a_reason_goes_only_with_module_warming() {
        for (code, expected) in [
            (
                subc_protocol::error_codes::MODULE_RELOADING,
                HostRefusalCode::ModuleReloading,
            ),
            (
                subc_protocol::error_codes::TARGET_UNAVAILABLE,
                HostRefusalCode::TargetUnavailable,
            ),
            (
                subc_protocol::error_codes::MODULE_TIMEOUT,
                HostRefusalCode::ModuleTimeout,
            ),
        ] {
            let body = refusal(
                code,
                "reloading",
                Some(json!({ "reason": NotReadyReason::DECLARED_NOT_READY })),
            );
            assert_eq!(
                host_refusal_hint(&body),
                Some(HostRefusalHint {
                    host_refusal: expected,
                    host_reason: None,
                }),
                "{code} must carry its code and no reason"
            );
        }
    }

    #[test]
    fn a_restore_is_named_by_its_reason_alone() {
        use subc_protocol::error_codes::{MODULE_RELOADING, TARGET_UNAVAILABLE};
        for (code, detail, expected) in [
            (
                TARGET_UNAVAILABLE,
                json!({"reason": "restoring", "expected_back": false}),
                Some(HostRefusalReason::Restoring),
            ),
            (
                TARGET_UNAVAILABLE,
                json!({"reason": "restoring"}),
                Some(HostRefusalReason::Restoring),
            ),
            (
                TARGET_UNAVAILABLE,
                json!({"state": "disabled", "expected_back": false}),
                None,
            ),
            (MODULE_RELOADING, json!({"reason": "restoring"}), None),
        ] {
            let hint = host_refusal_hint(&refusal(code, "restoring", Some(detail.clone())));
            assert_eq!(hint.unwrap().host_reason, expected, "{code} {detail}");
        }
    }

    #[test]
    fn a_non_retryable_refusal_produces_no_hint() {
        let body = refusal(
            subc_protocol::error_codes::UNKNOWN_MODULE,
            "no module named secret-vault",
            Some(json!({ "reason": NotReadyReason::DECLARED_NOT_READY })),
        );
        assert_eq!(host_refusal_hint(&body), None);
    }

    #[test]
    fn an_untyped_not_sent_stays_ambiguous_without_a_host_hint() {
        let outcome = classify_call_error(CallError::NotSent(Box::new(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "connection to the daemon dropped",
        ))));
        match outcome {
            DispatchOutcome::Ambiguous(detail) => {
                assert!(detail.contains("connection to the daemon dropped"));
            }
            other => panic!("untyped NotSent must remain ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn non_dispatch_proof_requires_every_attempt_and_an_allowlisted_typed_cause() {
        use subc_client_rs::NotSentCause::*;
        // WriterCapacity, WriterRejected and CompletionFailed have SDK-private
        // constructors in 0.32.20. Their classification is covered here at the
        // predicate boundary, not end to end through the scripted daemon.
        // The proof also requires SDK 0.32.20: in 0.32.19 a missing accepted
        // entry could become WriterRejected(true) in the deadline or close arm.
        // The close error could then retry, poisoning the whole-call history
        // even when a different cause ended the call. The fixed SDK must make
        // a missing entry after writer handoff OutcomeUnknown, never a proof.
        // A public socket cannot deterministically pause between removal of an
        // accepted pending entry and its completion. SDK not_sent_tests cover
        // that private gap with removed_accepted_pending_deadline_is_outcome_unknown,
        // removed_accepted_pending_close_is_outcome_unknown, and
        // removed_accepted_pending_close_does_not_retry_whole_call.
        let allowed = [
            RouteOpenRefused {
                code: "module_reloading".into(),
            },
            RouteOpenAbandoned,
            BeforeQueue,
            WriterCapacity,
            WriterRejected,
            DaemonRefusedBeforeForward {
                code: "module_reloading".into(),
            },
        ];
        for cause in allowed {
            assert!(
                allows_non_dispatch_proof(Some(true), Some(cause.clone())),
                "{cause:?}"
            );
            for bit in [Some(false), None] {
                assert!(
                    !allows_non_dispatch_proof(bit, Some(cause.clone())),
                    "{bit:?} {cause:?}"
                );
            }
        }
        for cause in [Some(InvalidResponse), Some(CompletionFailed), None] {
            for bit in [Some(true), Some(false), None] {
                assert!(
                    !allows_non_dispatch_proof(bit, cause.clone()),
                    "{bit:?} {cause:?}"
                );
            }
        }
    }

    use subc_protocol::manifest::{
        ManagementOperation, PipelineAppliesTo, PipelineStageKind, Tool,
    };

    fn write_test_connection_file(
        label: &str,
        address: std::net::SocketAddr,
        wire_version: Option<u8>,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        // A per-process counter, not only the clock, makes each directory
        // unique. Tests sharing a label run in parallel, and on macOS the
        // clock resolves to microseconds, so two tests starting in the same
        // microsecond got the same directory. Their atomic writes of
        // connection.json then raced, and one rename found its temp file gone.
        static NEXT_DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fed-catalog-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let connection_path = dir.join("connection.json");
        connection_file::write_atomic(
            &connection_path,
            &connection_file::ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version,
                endpoints: vec![connection_file::Endpoint {
                    host: address.ip().to_string(),
                    port: address.port(),
                }],
                key: vec![7; connection_file::MIN_KEY_LEN],
                daemon_id: [0; connection_file::DAEMON_ID_LEN],
                pid: std::process::id(),
                daemon_ver: "0.39.0".to_string(),
            },
        )
        .unwrap();
        (dir, connection_path)
    }

    async fn assert_catalog_connect_succeeds(wire_version: Option<u8>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (dir, connection_path) =
            write_test_connection_file("wire-version-accepted", address, wire_version);
        let (authenticated_tx, authenticated_rx) = tokio::sync::oneshot::channel();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            subc_transport::authenticate_server(
                &mut stream,
                &[7; connection_file::MIN_KEY_LEN],
                &[0; connection_file::DAEMON_ID_LEN],
                "test",
                // A hang guard only, as in the scripted daemon above.
                Duration::from_secs(30),
            )
            .await
            .unwrap();
            authenticated_tx.send(()).unwrap();
            let _ = close_rx.await;
        });
        let client = CatalogClient::new(&connection_path);

        let stream = client
            .connect()
            .await
            .expect("accepted wire version must complete TCP authentication");
        timeout(Duration::from_secs(30), authenticated_rx)
            .await
            .expect("server must authenticate the accepted connection")
            .expect("server must report successful authentication");
        drop(stream);
        close_tx.send(()).unwrap();
        timeout(Duration::from_secs(30), server)
            .await
            .expect("accepted wire version must attempt a TCP connection")
            .expect("listener task must not panic");
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn catalog_connect_rejects_mismatched_wire_version_before_tcp() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let file_version = subc_protocol::PROTOCOL_VERSION + 1;
        let (dir, connection_path) =
            write_test_connection_file("wire-version-mismatch", address, Some(file_version));
        let client = CatalogClient::new(&connection_path);

        let error = client
            .connect()
            .await
            .expect_err("mismatched wire version must fail before TCP");
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "mismatched wire version must not attempt a TCP connection"
        );
        let CatalogClientError::IncompatibleDaemon(message) = error else {
            panic!("mismatched wire version must be a permanent incompatibility: {error}");
        };
        assert!(
            message.contains(&file_version.to_string()),
            "error must name the daemon wire version: {message}"
        );
        assert!(
            message.contains(&subc_protocol::PROTOCOL_VERSION.to_string()),
            "error must name the supported wire version: {message}"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn catalog_connect_allows_absent_wire_version() {
        assert_catalog_connect_succeeds(None).await;
    }

    #[tokio::test]
    async fn catalog_connect_allows_matching_wire_version() {
        assert_catalog_connect_succeeds(Some(subc_protocol::PROTOCOL_VERSION)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn admission_facts_probe_connect_consumes_timeout_budget() {
        let client = CatalogClient::new(Path::new("unused-connector"));
        let connector = async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Err(CatalogClientError::Connect(
                "stalled connector finished".into(),
            ))
        };
        let started = tokio::time::Instant::now();
        let result = client
            .admission_facts_with_connector(Duration::from_secs(1), connector)
            .await;
        assert!(
            matches!(result, Err(CatalogClientError::Timeout)),
            "capability probe must cover connector wait: {result:?}"
        );
        assert_eq!(started.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn control_timeout_covers_connection_establishment() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "fed-catalog-connect-timeout-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let connection_path = dir.join("connection.json");
        connection_file::write_atomic(
            &connection_path,
            &connection_file::ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: Some(subc_protocol::PROTOCOL_VERSION),
                endpoints: vec![connection_file::Endpoint {
                    host: address.ip().to_string(),
                    port: address.port(),
                }],
                key: vec![7; connection_file::MIN_KEY_LEN],
                daemon_id: [0; connection_file::DAEMON_ID_LEN],
                pid: std::process::id(),
                daemon_ver: "0.39.0".to_string(),
            },
        )
        .unwrap();
        let client = CatalogClient::new(&connection_path);
        let budget = Duration::from_millis(50);
        let started = std::time::Instant::now();

        let error = client.list_with_timeout(budget).await.unwrap_err();

        assert!(matches!(error, CatalogClientError::Timeout), "{error}");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "connection establishment exceeded the control budget: {:?}",
            started.elapsed()
        );
        drop(listener);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn control_correlation_skips_reserved_zero_after_wrap() {
        let counter = std::sync::atomic::AtomicU64::new(u64::MAX);

        assert_eq!(next_nonzero_corr(&counter), u64::MAX);
        assert_eq!(next_nonzero_corr(&counter), 1);
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    fn phone_declaration_entry() -> CatalogEntry {
        CatalogEntry::new(
            "quota",
            vec![tool_role(), management_role(Concurrency::Serial)],
            vec![],
        )
    }

    fn phone_declaration(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        value.as_object().unwrap().clone()
    }

    fn operation_for(audiences: impl IntoIterator<Item = PhoneAudience>) -> PhoneOperation {
        PhoneOperation {
            audiences: audiences.into_iter().collect(),
            ..Default::default()
        }
    }

    #[test]
    fn phone_declaration_valid_v1() {
        let declaration = phone_declaration(json!({"version": 1, "phone_operations": [
            {"surface": "tool", "name": "read", "audience": ["phone"]},
            {"surface": "management", "name": "usage.get", "audience": ["simulator"]}
        ]}));
        let (operations, warning) =
            parse_phone_operations(&phone_declaration_entry(), Some(&declaration));
        assert_eq!(warning, None);
        assert_eq!(
            operations,
            BTreeMap::from([
                (
                    (PhoneOperationSurface::Tool, "read".into()),
                    operation_for([PhoneAudience::Phone])
                ),
                (
                    (PhoneOperationSurface::Management, "usage.get".into()),
                    operation_for([PhoneAudience::Simulator])
                ),
            ])
        );
    }

    #[test]
    fn phone_declaration_wrong_version_ignores_whole() {
        for version in [json!(2), json!(0), json!("1"), json!(1.0), json!(null)] {
            let declaration = phone_declaration(json!({"version": version, "phone_operations": [
                {"surface": "tool", "name": "read", "audience": ["phone"]}
            ]}));
            let (operations, warning) =
                parse_phone_operations(&phone_declaration_entry(), Some(&declaration));
            assert!(
                operations.is_empty(),
                "version {version} must ignore the whole declaration"
            );
            assert_eq!(warning, Some("unsupported declaration version"));
        }
    }

    #[test]
    fn phone_declaration_unknown_audience_is_ignored() {
        let declaration = phone_declaration(json!({"version": 1, "phone_operations": [
            {"surface": "tool", "name": "read", "audience": ["future", "phone"]},
            {"surface": "management", "name": "usage.get", "audience": ["computer"]}
        ]}));
        let (operations, warning) =
            parse_phone_operations(&phone_declaration_entry(), Some(&declaration));
        assert_eq!(warning, None, "unknown audiences are an extension point");
        assert_eq!(
            operations,
            BTreeMap::from([(
                (PhoneOperationSurface::Tool, "read".into()),
                operation_for([PhoneAudience::Phone])
            ),])
        );
    }

    #[test]
    fn phone_declaration_duplicate_audiences_union() {
        let declaration = phone_declaration(json!({"version": 1, "phone_operations": [
            {"surface": "tool", "name": "read", "audience": ["phone"]},
            {"surface": "tool", "name": "read", "audience": ["simulator"]},
            {"surface": "tool", "name": "read", "audience": ["phone"]}
        ]}));
        let (operations, _) =
            parse_phone_operations(&phone_declaration_entry(), Some(&declaration));
        assert_eq!(
            operations,
            BTreeMap::from([(
                (PhoneOperationSurface::Tool, "read".into()),
                operation_for([PhoneAudience::Phone, PhoneAudience::Simulator])
            ),])
        );
    }

    #[test]
    fn app_only_declaration_names_itself_but_phone_text_stays_from_phone_entries() {
        let declaration = phone_declaration(json!({"version": 1, "phone_operations": [
            {"surface": "tool", "name": "read", "audience": ["app"],
             "title": "Read usage", "description": "Shows this computer's usage."},
            {"surface": "management", "name": "usage.get", "audience": ["app"],
             "title": "App text"},
            {"surface": "management", "name": "usage.get", "audience": ["phone"]}
        ]}));
        let (operations, warning) =
            parse_phone_operations(&phone_declaration_entry(), Some(&declaration));
        assert_eq!(warning, None);
        assert_eq!(
            operations,
            BTreeMap::from([
                (
                    (PhoneOperationSurface::Tool, "read".into()),
                    PhoneOperation {
                        audiences: [PhoneAudience::App].into(),
                        title: Some("Read usage".into()),
                        description: Some("Shows this computer's usage.".into()),
                    }
                ),
                // Reaches phones, so an app entry's text must not name it.
                (
                    (PhoneOperationSurface::Management, "usage.get".into()),
                    operation_for([PhoneAudience::App, PhoneAudience::Phone])
                ),
            ])
        );
    }

    #[test]
    fn phone_declaration_requires_own_live_surface() {
        let declaration = phone_declaration(json!({"version": 1, "phone_operations": [
            {"surface": "tool", "name": "absent", "audience": ["phone"]},
            {"surface": "management", "name": "read", "audience": ["phone"]},
            {"surface": "tool", "name": "usage.get", "audience": ["phone"]}
        ]}));
        let (operations, warning) =
            parse_phone_operations(&phone_declaration_entry(), Some(&declaration));
        assert!(operations.is_empty());
        assert!(warning.is_some());
    }

    #[test]
    fn phone_declaration_consumed_service_is_refused() {
        let mut entry = phone_declaration_entry();
        entry.module_id = "claustrum".into();
        let declaration = phone_declaration(json!({"version": 1, "phone_operations": [
            {"surface": "tool", "name": "read", "audience": ["phone"]},
            {"surface": "management", "name": "usage.get", "audience": ["simulator"]}
        ]}));
        let (operations, warning) = parse_phone_operations(&entry, Some(&declaration));
        assert!(operations.is_empty());
        assert!(warning.is_some());
    }

    /// The same name as an operation is fine, and it's what the module should use.
    #[test]
    fn a_declared_tool_that_no_client_can_name_is_left_out() {
        let mut tools = tool_role();
        if let ProviderRole::ToolProvider { tools, .. } = &mut tools {
            tools[0].name = "usage.get".into();
        }
        let entry = CatalogEntry::new(
            "quota",
            vec![tools, management_role(Concurrency::Serial)],
            vec![],
        );
        let declaration = phone_declaration(json!({"version": 1, "phone_operations": [
            {"surface": "tool", "name": "usage.get", "audience": ["phone"]},
            {"surface": "management", "name": "usage.get", "audience": ["phone"]}
        ]}));
        let (operations, warning) = parse_phone_operations(&entry, Some(&declaration));
        assert_eq!(
            operations.keys().collect::<Vec<_>>(),
            [&(PhoneOperationSurface::Management, "usage.get".to_owned())]
        );
        assert!(warning.is_some());
    }

    #[test]
    fn phone_declaration_never_federate_is_refused() {
        let names = crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS;
        let mut role = management_role(Concurrency::Serial);
        if let ProviderRole::ManagementSurface { operations, .. } = &mut role {
            *operations = names
                .iter()
                .map(|name| ManagementOperation {
                    name: (*name).into(),
                    description: None,
                    kind: ManagementOperationKind::Query,
                })
                .collect();
        }
        let entry = CatalogEntry::new("quota", vec![role], vec![]);
        let declaration = phone_declaration(
            json!({"version": 1, "phone_operations": names.iter().map(|name| {
            json!({"surface": "management", "name": name, "audience": ["phone"]})
        }).collect::<Vec<_>>()}),
        );
        let (operations, warning) = parse_phone_operations(&entry, Some(&declaration));
        assert!(operations.is_empty());
        assert!(warning.is_some());
    }

    async fn phone_catalog_script(
        responses: Vec<(Option<&str>, u64, CatalogEntry)>,
    ) -> (
        CatalogClient,
        tokio::task::JoinHandle<()>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (client, server, reads, _) = phone_catalog_script_modules(
            responses
                .into_iter()
                .map(|(module, generation, entry)| {
                    (module, generation, vec![entry], Duration::ZERO)
                })
                .collect(),
        )
        .await;
        (client, server, reads)
    }

    pub(crate) async fn phone_catalog_script_modules(
        responses: Vec<(Option<&str>, u64, Vec<CatalogEntry>, Duration)>,
    ) -> (
        CatalogClient,
        tokio::task::JoinHandle<()>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = CatalogClient::new(Path::new("unused-connector"));
        *client.stream.lock().await = Some(
            TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap(),
        );
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&reads);
        let plain_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let plain_count = Arc::clone(&plain_reads);
        let responses: Vec<_> = responses
            .into_iter()
            .map(|(module, generation, entries, delay)| {
                (module.map(str::to_owned), generation, entries, delay)
            })
            .collect();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for (module_id, generation, entries, delay) in responses {
                let request = timeout(Duration::from_secs(30), read_frame(&mut stream))
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(body, json!({"op": "catalog.list", "module_id": module_id}));
                if module_id.is_some() {
                    count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                } else {
                    plain_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let reply = Frame::build(FrameType::Response, Flags::new(false, Priority::Passive, false), 0, 0, request.header.corr,
                    serde_json::to_vec(&json!({"op": "catalog.list", "generation": generation, "modules": entries, "subc_ops": []})).unwrap()).unwrap();
                let written = write_frame(&mut stream, &reply).await;
                if delay.is_zero() {
                    written.unwrap();
                }
            }
        });
        (client, server, reads, plain_reads)
    }

    pub(crate) fn phone_catalog_entry(digest: &str) -> CatalogEntry {
        let mut entry = phone_declaration_entry();
        entry.first_party = Some(true);
        entry.incarnation = Some("daemon-incarnation".into());
        entry.spawn = Some(7);
        entry.effective_declarations_digest = Some(digest.into());
        entry
    }

    pub(crate) fn reviewed_connector_entry() -> CatalogEntry {
        use subc_protocol::manifest::OperationDelivery;

        let mut entry = CatalogEntry::new(
            "mcp-stdio-adapter",
            vec![ProviderRole::ManagementSurface {
                operations: ["connectors.list", "connectors.watch", "connectors.status"]
                    .into_iter()
                    .map(|name| ManagementOperation {
                        name: name.into(),
                        description: Some(format!("Description for {name}.")),
                        kind: ManagementOperationKind::Query,
                    })
                    .collect(),
                config_schema: json!({}),
                observability: vec![],
                identity_scope: vec![],
                concurrency: Concurrency::ModuleManaged,
            }],
            vec![],
        )
        .with_nonce_verified(true);
        entry.display_name = Some("MCP Servers".into());
        entry.incarnation = Some("daemon-incarnation".into());
        entry.spawn = Some(7);
        entry.effective_declarations_digest =
            Some("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a".into());
        entry
            .operation_delivery
            .insert("connectors.watch".into(), OperationDelivery::Watch);
        entry
            .operation_titles
            .insert("connectors.list".into(), "List servers".into());
        entry
            .operation_titles
            .insert("connectors.watch".into(), "Watch servers".into());
        entry
    }

    #[tokio::test]
    async fn reviewed_connector_declarations_follow_live_catalog() {
        let running = reviewed_connector_entry();
        let mut empty_declarations = running.clone();
        empty_declarations.effective_declarations = Some(BTreeMap::new());
        let mut unverified = running.clone();
        unverified.nonce_verified = false;
        let mut changed_list = running.clone();
        let mut changed_watch = running.clone();
        for (entry, index) in [(&mut changed_list, 0), (&mut changed_watch, 1)] {
            let ProviderRole::ManagementSurface { operations, .. } = &mut entry.roles[0] else {
                unreachable!();
            };
            operations[index].kind = ManagementOperationKind::Mutate;
        }
        let mut missing_list = running.clone();
        let ProviderRole::ManagementSurface { operations, .. } = &mut missing_list.roles[0] else {
            unreachable!();
        };
        operations.remove(0);
        let mut missing_delivery = running.clone();
        missing_delivery.operation_delivery.clear();
        let mut other = running.clone();
        other.module_id = "other-module".into();
        other.effective_declarations_digest = None;
        let mut vault = other.clone();
        vault.module_id = "claustrum".into();

        let cases = [
            (
                running.clone(),
                &["connectors.list", "connectors.watch"][..],
            ),
            (unverified, &[][..]),
            (changed_list, &["connectors.watch"][..]),
            (changed_watch, &["connectors.list"][..]),
            (missing_list, &["connectors.watch"][..]),
            (missing_delivery, &["connectors.list"][..]),
            (other, &[][..]),
            (vault, &[][..]),
        ];
        let mut responses = vec![
            (None, 1, running),
            (Some("mcp-stdio-adapter"), 1, empty_declarations),
        ];
        responses.extend(
            cases
                .iter()
                .skip(1)
                .enumerate()
                .map(|(i, (entry, _))| (None, i as u64 + 2, entry.clone())),
        );
        let (client, server, reads) = phone_catalog_script(responses).await;
        for (entry, expected) in cases {
            let catalog = client.list().await.unwrap();
            let declaration = &catalog.phone_declarations[&entry.module_id];
            assert_eq!(
                declaration.effective_digest,
                entry.effective_declarations_digest
            );
            assert_eq!(
                declaration.operations,
                expected
                    .iter()
                    .map(|name| (
                        (PhoneOperationSurface::Management, (*name).to_owned()),
                        operation_for([PhoneAudience::Phone]),
                    ))
                    .collect(),
                "catalog generation {} for {}",
                catalog.generation,
                entry.module_id,
            );
        }
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        server.await.unwrap();
    }

    /// A phone may install a tested harness and see which ones are there.
    /// Everything else of that module stays closed to it.
    #[test]
    fn reviewed_harness_declarations_follow_live_catalog() {
        let mut running = CatalogEntry::new(
            "thalamus-harness",
            vec![ProviderRole::ManagementSurface {
                operations: [
                    ("harness.status", ManagementOperationKind::Query),
                    ("harness.install", ManagementOperationKind::Mutate),
                    ("harness.remove", ManagementOperationKind::Mutate),
                ]
                .into_iter()
                .map(|(name, kind)| ManagementOperation {
                    name: name.into(),
                    description: None,
                    kind,
                })
                .collect(),
                config_schema: json!({}),
                observability: vec![],
                identity_scope: vec![],
                concurrency: Concurrency::ModuleManaged,
            }],
            vec![],
        )
        .with_nonce_verified(true);
        running.incarnation = Some("daemon-incarnation".into());
        running.spawn = Some(7);
        running.effective_declarations_digest =
            Some("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a".into());
        let mut unverified = running.clone();
        unverified.nonce_verified = false;
        let mut install_as_query = running.clone();
        let ProviderRole::ManagementSurface { operations, .. } = &mut install_as_query.roles[0]
        else {
            unreachable!();
        };
        operations[1].kind = ManagementOperationKind::Query;

        let mut status_as_change = running.clone();
        let ProviderRole::ManagementSurface { operations, .. } = &mut status_as_change.roles[0]
        else {
            unreachable!();
        };
        operations[0].kind = ManagementOperationKind::Mutate;

        for (entry, expected) in [
            (&running, &["harness.install", "harness.status"][..]),
            (&unverified, &[][..]),
            (&install_as_query, &["harness.status"][..]),
            (&status_as_change, &["harness.install"][..]),
        ] {
            let mut declarations = PhoneOperations::new();
            add_reviewed_phone_operations(entry, &mut declarations);
            assert_eq!(
                declarations,
                expected
                    .iter()
                    .map(|name| (
                        (PhoneOperationSurface::Management, (*name).to_owned()),
                        if *name == "harness.status" {
                            operation_for([PhoneAudience::Phone, PhoneAudience::App])
                        } else {
                            operation_for([PhoneAudience::Phone])
                        },
                    ))
                    .collect(),
            );
        }
    }

    pub(crate) fn phone_catalog_filtered(mut entry: CatalogEntry) -> CatalogEntry {
        entry.requested_declarations = Some(BTreeMap::from([(
            "custom-callosum".into(),
            phone_declaration(json!({
                "version": 1, "phone_operations": [{"surface": "management", "name": "usage.reset", "audience": ["phone"]}]
            })),
        )]));
        entry.effective_declarations = Some(BTreeMap::from([
            (
                "custom-callosum".into(),
                phone_declaration(json!({"version": 1, "phone_operations": [
                    {"surface": "tool", "name": "read", "audience": ["phone"]}
                ]})),
            ),
            ("callosum".into(), phone_declaration(json!({"version": 9}))),
        ]));
        entry
    }

    pub(crate) fn restart_sample_entries() -> [(u64, CatalogEntry); 4] {
        macro_rules! sample {
            ($phase:literal) => {
                include_bytes!(concat!(
                    "../../../test-vectors/catalog-state-v1/catalog-list.",
                    $phase,
                    ".reply.json"
                ))
            };
        }
        let samples: [&[u8]; 4] = [
            sample!("running"),
            sample!("accepting"),
            sample!("warming"),
            sample!("replaced"),
        ];
        samples.map(|body| {
            let ClientControlResponse::CatalogList {
                generation,
                mut modules,
                ..
            } = decode_catalog_response(body).unwrap()
            else {
                panic!("expected a catalog.list reply");
            };
            assert_eq!(modules.len(), 1);
            (generation, modules.pop().unwrap())
        })
    }

    #[tokio::test]
    async fn catalog_restart_samples_keep_declared_operations_only_in_offers() {
        let [(first_gen, mut first), (accepting_gen, accepting), (warming_gen, warming), (last_gen, mut last)] =
            restart_sample_entries();
        first.spawn = Some(7);
        first.effective_declarations_digest = Some("old-effective".into());
        last.spawn = Some(8);
        last.incarnation = Some("replacement-daemon-incarnation".into());
        last.effective_declarations_digest = Some("new-effective".into());
        const MODULE: &str = "sample-reader";
        let filtered = |entry| {
            let mut entry = phone_catalog_filtered(entry);
            entry.effective_declarations.as_mut().unwrap().insert(
                "custom-callosum".into(),
                phone_declaration(json!({"version": 1, "phone_operations": [
                    {"surface": "tool", "name": "read", "audience": ["phone", "app"]}
                ]})),
            );
            entry
        };
        let (client, server, reads) = phone_catalog_script(vec![
            (None, first_gen, first.clone()),
            (Some(MODULE), first_gen, filtered(first)),
            (None, accepting_gen, accepting),
            (None, warming_gen, warming),
            (None, last_gen, last.clone()),
            (Some(MODULE), last_gen, filtered(last)),
        ])
        .await;
        for (generation, drain, spawn) in [
            (first_gen, false, 7),
            (accepting_gen, true, 7),
            (warming_gen, true, 7),
            (last_gen, false, 8),
        ] {
            let catalog = client.list_for_provider("custom-callosum").await.unwrap();
            assert_eq!(catalog.generation, generation);
            assert_eq!(
                catalog.target_pin(MODULE).map(|pin| pin.spawn),
                (!drain).then_some(spawn)
            );
            assert_eq!(
                catalog.phone_declarations[MODULE].operations.is_empty(),
                drain
            );
            let offer = &catalog.offered_phone_declarations()[MODULE];
            assert_eq!(
                offer.spawn,
                Some(spawn),
                "offer registration at generation {generation}"
            );
            assert_eq!(
                offer.incarnation.as_deref(),
                Some(if spawn == 7 {
                    "catalog-state-fixture"
                } else {
                    "replacement-daemon-incarnation"
                })
            );
            assert_eq!(
                offer.operations[&(PhoneOperationSurface::Tool, "read".into())].audiences,
                BTreeSet::from([PhoneAudience::Phone, PhoneAudience::App])
            );
        }
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 2);
        server.await.unwrap();
    }

    #[test]
    fn catalog_restart_samples_restore_offer_marks_but_not_raw_principal() {
        let [(_, mut running), (_, accepting), (_, warming), (_, replaced)] =
            restart_sample_entries();
        let provider = |mut entry: CatalogEntry| {
            entry
                .capabilities
                .as_mut()
                .unwrap()
                .provides
                .push(subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY.into());
            entry
        };
        running.nonce_verified = true;
        running.first_party = Some(true);
        running.effective_declarations_digest = Some("effective".into());
        let running = provider(running);
        for drain in [provider(accepting), provider(warming)] {
            assert!(is_catalog_drain(&drain));
            assert_eq!(
                federated_provider_registrations(std::slice::from_ref(&drain))["sample-reader"]
                    .principal,
                None
            );
            let offer = with_offer_marks(drain.clone(), Some(&running));
            assert_eq!(offer.first_party, Some(true));
            assert_eq!(offer.origin, running.origin);
            assert_eq!(offer.incarnation, running.incarnation);
            assert_eq!(
                offer.requested_declarations_digest,
                running.requested_declarations_digest
            );
            assert_eq!(
                offer.approved_declarations_digest,
                running.approved_declarations_digest
            );
            assert_eq!(
                offer.effective_declarations_digest,
                running.effective_declarations_digest
            );
            assert_eq!(
                federated_provider_registrations(&[offer])["sample-reader"].principal,
                Some(subc_protocol::Principal::Reserved {
                    module_id: "sample-reader".into()
                })
            );
            let unknown = with_offer_marks(drain, None);
            assert!(!unknown.nonce_verified);
            assert!(unknown.incarnation.is_none());
            assert!(unknown.effective_declarations_digest.is_none());
        }
        assert_eq!(
            federated_provider_registrations(&[provider(replaced)])["sample-reader"].principal,
            None
        );
    }

    #[tokio::test]
    async fn catalog_restart_samples_clear_offers_on_loss_and_reconnect() {
        let [(_, mut running), (_, accepting), (_, warming), _] = restart_sample_entries();
        running.nonce_verified = true;
        let mut starting = accepting.clone();
        starting.state = Some(CatalogState::Starting);
        const MODULE: &str = "sample-reader";
        let mut responses = vec![(None, 1, vec![accepting], Duration::ZERO)];
        for (index, terminal) in [
            Some(CatalogState::Stopped),
            Some(CatalogState::Failed),
            None,
        ]
        .into_iter()
        .enumerate()
        {
            let generation = 2 + 3 * index as u64;
            responses.push((None, generation, vec![running.clone()], Duration::ZERO));
            responses.push((
                None,
                generation + 1,
                terminal
                    .map(|state| {
                        let mut entry = warming.clone();
                        entry.state = Some(state);
                        entry
                    })
                    .into_iter()
                    .collect(),
                Duration::ZERO,
            ));
            responses.push((None, generation + 2, vec![starting.clone()], Duration::ZERO));
        }
        responses.push((None, 11, vec![running], Duration::ZERO));
        let (client, server, _, _) = phone_catalog_script_modules(responses).await;
        for generation in 1..=11 {
            let catalog = client.list().await.unwrap();
            assert_eq!(catalog.generation, generation);
            if [1, 4, 7, 10].contains(&generation) {
                let offers = catalog.drain_offers.unwrap();
                assert!(!offers.sharing.modules.contains(MODULE));
                assert!(offers.phone_declarations[MODULE].incarnation.is_none());
                assert!(offers.phone_declarations[MODULE].operations.is_empty());
            }
        }
        server.await.unwrap();
        assert!(client.list().await.is_err(), "disconnected catalog stream");
        assert!(client
            .phone_declarations
            .lock()
            .await
            .running_offers
            .is_empty());
        let (reconnected, server, _) = phone_catalog_script(vec![(None, 11, warming)]).await;
        *client.stream.lock().await = reconnected.stream.lock().await.take();
        let offers = client.list().await.unwrap().drain_offers.unwrap();
        assert!(!offers.sharing.modules.contains(MODULE));
        assert!(offers.phone_declarations[MODULE].incarnation.is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fleet_carrier_catalog_wakes_only_on_entorhinal_changes() {
        let mut unrelated = phone_declaration_entry();
        unrelated.effective_declarations_digest = None;
        unrelated.module_id = crate::notice::AGENT_COORDINATION.into();
        let mut entorhinal = unrelated.clone();
        entorhinal.module_id = crate::fleet_carrier::ENTORHINAL_MODULE.into();
        let mut changed_entorhinal = entorhinal.clone();
        changed_entorhinal.ready = !entorhinal.ready;
        let (client, server, _, _) = phone_catalog_script_modules(vec![
            (None, 1, vec![entorhinal.clone()], Duration::ZERO),
            (None, 2, vec![entorhinal, unrelated.clone()], Duration::ZERO),
            (
                None,
                3,
                vec![changed_entorhinal, unrelated.clone()],
                Duration::ZERO,
            ),
            (None, 4, vec![unrelated], Duration::ZERO),
        ])
        .await;
        let mut changes = client.entorhinal_registration();
        let agents = client.agent_coordination();
        client.list().await.unwrap();
        assert!(changes.has_changed().unwrap());
        assert!(changes.borrow_and_update().is_some());
        assert!(!agents.has_changed().unwrap());
        client.list().await.unwrap();
        assert!(!changes.has_changed().unwrap());
        assert!(agents.has_changed().unwrap());
        assert!(agents.borrow().is_some());
        client.list().await.unwrap();
        assert!(changes.has_changed().unwrap());
        assert!(changes.borrow_and_update().is_some());
        client.list().await.unwrap();
        assert!(changes.has_changed().unwrap());
        assert!(changes.borrow_and_update().is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn catalog_lifecycle_filters_before_building_local_views() {
        let rows = [
            ("legacy", None, true),
            ("running", Some("running"), true),
            ("starting", Some("starting"), true),
            ("restarting", Some("restarting"), true),
            ("stopped", Some("stopped"), false),
            ("disabled", Some("disabled"), false),
            ("failed", Some("failed"), false),
            ("future", Some("future_state"), false),
        ];
        let entries = rows
            .iter()
            .map(|(id, state, _)| {
                let mut wire = serde_json::to_value(phone_declaration_entry()).unwrap();
                wire["module_id"] = json!(id);
                wire["ready"] = json!(matches!(state, None | Some("running")));
                wire["nonce_verified"] = json!(true);
                if let Some(state) = state {
                    wire["state"] = json!(state);
                }
                if *id == "restarting" {
                    wire["effective_declarations_digest"] = json!("approved");
                }
                serde_json::from_value::<CatalogEntry>(wire).unwrap()
            })
            .collect::<Vec<_>>();
        let filtered = phone_catalog_filtered(
            entries
                .iter()
                .find(|entry| entry.module_id == "restarting")
                .unwrap()
                .clone(),
        );
        let (client, server, reads, _) = phone_catalog_script_modules(vec![
            (None, 1, entries, Duration::ZERO),
            (Some("restarting"), 1, vec![filtered], Duration::ZERO),
        ])
        .await;
        let catalog = client.list_for_provider("custom-callosum").await.unwrap();
        for (id, _, keep) in rows {
            assert_eq!(
                catalog.modules.iter().any(|entry| entry.module_id == id),
                keep,
                "offer for {id}"
            );
            assert_eq!(
                catalog.sharing.modules.contains(id),
                keep,
                "sharing for {id}"
            );
            assert_eq!(
                catalog.phone_declarations.contains_key(id),
                keep,
                "declarations for {id}"
            );
        }
        assert!(catalog.phone_declarations["restarting"]
            .operations
            .contains_key(&(PhoneOperationSurface::Tool, "read".into())));
        assert!(catalog.target_pin("restarting").is_none());
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn phone_declaration_uses_effective_set_not_first_party_or_requested_set() {
        let mut third_party = phone_catalog_entry("empty-approved");
        third_party.approved_declarations_digest = Some("empty-approved".into());
        third_party.first_party = Some(false);
        third_party.hosts_third_party_code = Some(true);
        third_party.effective_declarations_digest = Some("empty".into());
        let mut filtered_third_party = third_party.clone();
        filtered_third_party.requested_declarations = Some(BTreeMap::from([(
            "callosum".into(),
            phone_declaration(json!({"version": 1, "phone_operations": [
                {"surface": "tool", "name": "read", "audience": ["phone"]}
            ]})),
        )]));
        filtered_third_party.effective_declarations = Some(BTreeMap::new());

        let mut trusted_spawn = third_party.clone();
        trusted_spawn.hosts_third_party_code = Some(false);
        trusted_spawn.effective_declarations_digest = Some("effective".into());
        let mut filtered_trusted_spawn = trusted_spawn.clone();
        filtered_trusted_spawn.effective_declarations =
            filtered_third_party.requested_declarations.clone();

        let (client, server, reads) = phone_catalog_script(vec![
            (None, 1, third_party),
            (Some("quota"), 1, filtered_third_party),
            (None, 2, trusted_spawn),
            (Some("quota"), 2, filtered_trusted_spawn),
        ])
        .await;
        let blocked = client.list_for_provider("callosum").await.unwrap();
        assert!(blocked.phone_declarations["quota"].operations.is_empty());
        let granted = client.list_for_provider("callosum").await.unwrap();
        assert!(granted.phone_declarations["quota"]
            .operations
            .contains_key(&(PhoneOperationSurface::Tool, "read".into())));
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 2);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn phone_declaration_digest_fetches_once_then_reuses_effective_own_key() {
        let first = phone_catalog_entry("first");
        let second = phone_catalog_entry("second");
        let (client, server, reads) = phone_catalog_script(vec![
            (None, 1, first.clone()),
            (Some("quota"), 1, phone_catalog_filtered(first.clone())),
            (None, 1, first),
            (None, 2, second.clone()),
            (Some("quota"), 2, phone_catalog_filtered(second.clone())),
            (None, 2, second),
        ])
        .await;
        for (expected_reads, expected_digest) in
            [(1, "first"), (1, "first"), (2, "second"), (2, "second")]
        {
            let catalog = client.list_for_provider("custom-callosum").await.unwrap();
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::Relaxed),
                expected_reads
            );
            let declaration = &catalog.phone_declarations["quota"];
            assert_eq!(
                declaration.effective_digest.as_deref(),
                Some(expected_digest)
            );
            assert_eq!(
                declaration.incarnation.as_deref(),
                Some("daemon-incarnation")
            );
            assert_eq!(declaration.spawn, Some(7));
            assert_eq!(
                declaration.operations,
                BTreeMap::from([(
                    (PhoneOperationSurface::Tool, "read".into()),
                    operation_for([PhoneAudience::Phone])
                ),])
            );
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn phone_declaration_revalidation_only_runs_when_raw_or_live_surfaces_change() {
        let entry = phone_catalog_entry("stable");
        let mut removed = entry.clone();
        for role in &mut removed.roles {
            if let ProviderRole::ToolProvider { tools, .. } = role {
                tools.clear();
            }
        }
        let (client, server, reads) = phone_catalog_script(vec![
            (None, 1, entry.clone()),
            (Some("quota"), 1, phone_catalog_filtered(entry.clone())),
            (None, 1, entry),
            (None, 2, removed),
        ])
        .await;
        let mut validations = Vec::new();
        for expected_grant in [true, true, false] {
            let catalog = client.list_for_provider("custom-callosum").await.unwrap();
            assert_eq!(
                catalog.phone_declarations["quota"]
                    .operations
                    .contains_key(&(PhoneOperationSurface::Tool, "read".into())),
                expected_grant
            );
            validations.push(client.phone_declarations.lock().await.validations);
        }
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        server.await.unwrap();
        assert_eq!(validations, [1, 1, 2]);
    }

    #[tokio::test]
    async fn phone_declaration_race_keeps_cache_and_retries_unread_digest() {
        for race in ["digest", "incarnation", "spawn"] {
            let first = phone_catalog_entry("first");
            let second = phone_catalog_entry("second");
            let mut raced = phone_catalog_filtered(second.clone());
            match race {
                "digest" => raced.effective_declarations_digest = Some("raced".into()),
                "incarnation" => raced.incarnation = Some("raced".into()),
                "spawn" => raced.spawn = Some(8),
                _ => {}
            }
            let (client, server, reads) = phone_catalog_script(vec![
                (None, 1, first.clone()),
                (Some("quota"), 1, phone_catalog_filtered(first)),
                (None, 2, second.clone()),
                (Some("quota"), 3, raced),
                (None, 2, second.clone()),
                (Some("quota"), 2, phone_catalog_filtered(second)),
            ])
            .await;
            let initial = client.list_for_provider("custom-callosum").await.unwrap();
            let initial_raw = client.phone_declarations.lock().await.modules["quota"]
                .raw
                .clone();
            let raced = client.list_for_provider("custom-callosum").await.unwrap();
            assert_eq!(raced.generation, 2);
            assert_eq!(raced.modules.len(), 1);
            assert!(
                raced.phone_declarations["quota"].operations.is_empty(),
                "{race}"
            );
            assert_eq!(
                client.phone_declarations.lock().await.modules["quota"].parsed,
                initial.phone_declarations["quota"]
            );
            assert_eq!(
                client.phone_declarations.lock().await.modules["quota"].raw,
                initial_raw
            );
            let retried = client.list_for_provider("custom-callosum").await.unwrap();
            assert_eq!(
                retried.phone_declarations["quota"]
                    .effective_digest
                    .as_deref(),
                Some("second")
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 3);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn phone_declaration_none_digest_never_reads_and_clears_previous() {
        let mut absent = phone_catalog_entry("unused");
        absent.effective_declarations_digest = None;
        absent.requested_declarations_digest = Some("requested-only".into());
        let present = phone_catalog_entry("approved");
        let (client, server, reads) = phone_catalog_script(vec![
            (None, 1, absent.clone()),
            (None, 2, present.clone()),
            (Some("quota"), 2, phone_catalog_filtered(present)),
            (None, 3, absent),
        ])
        .await;
        let empty = client.list_for_provider("custom-callosum").await.unwrap();
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(empty.phone_declarations["quota"].operations.is_empty());
        assert_eq!(empty.phone_declarations["quota"].effective_digest, None);
        assert_eq!(empty.phone_declarations["quota"].spawn, Some(7));
        let declared = client.list_for_provider("custom-callosum").await.unwrap();
        assert!(!declared.phone_declarations["quota"].operations.is_empty());
        let cleared = client.list_for_provider("custom-callosum").await.unwrap();
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(cleared.generation, 3);
        assert_eq!(cleared.phone_declarations, empty.phone_declarations);
        assert!(client.phone_declarations.lock().await.modules["quota"]
            .raw
            .is_none());
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn phone_declaration_budget_expiry_preserves_entries_and_plain_catalog() {
        // Socket readiness uses real I/O. Keep the executor runnable so its
        // paused clock cannot jump to a timeout before a reply reaches it.
        let keep_awake = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        let initial: Vec<_> = ["first", "slow", "later"]
            .into_iter()
            .map(|id| {
                let mut entry = phone_catalog_entry("old");
                entry.module_id = id.into();
                entry
            })
            .collect();
        let mut changed = initial.clone();
        for entry in &mut changed[1..] {
            entry.effective_declarations_digest = Some("new".into());
            entry.spawn = Some(9);
        }
        let mut new = phone_catalog_entry("new");
        new.module_id = "new-module".into();
        changed.push(new);
        let mut responses = vec![(None, 1, initial.clone(), Duration::ZERO)];
        for entry in &initial {
            responses.push((
                Some(entry.module_id.as_str()),
                1,
                vec![phone_catalog_filtered(entry.clone())],
                Duration::ZERO,
            ));
        }
        responses.push((None, 2, changed.clone(), Duration::ZERO));
        responses.push((
            Some("slow"),
            2,
            vec![phone_catalog_filtered(changed[1].clone())],
            Duration::from_secs(1),
        ));
        let (client, server, reads, _) = phone_catalog_script_modules(responses).await;
        let client = Arc::new(client);
        let before = client.list_for_provider("custom-callosum").await.unwrap();
        assert_eq!(before.phone_declarations.len(), 3);
        let before_raw: Vec<_> = client
            .phone_declarations
            .lock()
            .await
            .modules
            .values()
            .map(|cached| cached.raw.clone())
            .collect();
        let started = tokio::time::Instant::now();
        let polling = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .list_for_provider_with_timeout("custom-callosum", Duration::from_millis(50))
                    .await
            }
        });
        let hang_guard = std::time::Instant::now();
        while reads.load(std::sync::atomic::Ordering::Relaxed) != 4 {
            assert!(
                hang_guard.elapsed() < Duration::from_secs(30),
                "filtered read never arrived"
            );
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(50)).await;
        let after = polling.await.unwrap().unwrap();
        keep_awake.abort();
        assert_eq!(started.elapsed(), Duration::from_millis(50));
        assert_eq!(after.generation, 2);
        assert_eq!(after.modules.len(), 4);
        assert_eq!(
            after.phone_declarations["first"],
            before.phone_declarations["first"]
        );
        for id in ["slow", "later", "new-module"] {
            assert!(after.phone_declarations[id].operations.is_empty());
        }
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 4);
        assert_eq!(
            client
                .phone_declarations
                .lock()
                .await
                .modules
                .values()
                .map(|cached| cached.raw.clone())
                .collect::<Vec<_>>(),
            before_raw
        );
        server.await.unwrap();
    }

    fn tool_role() -> ProviderRole {
        ProviderRole::ToolProvider {
            tools: vec![Tool {
                name: "read".to_string(),
                description: Some("Read a file".to_string()),
                execution_mode: ExecutionMode::Pure,
                schema: json!({ "type": "object" }),
            }],
            identity_scope: vec![],
            concurrency: Concurrency::StatelessParallel,
            emits_push: false,
            sub_supervises: false,
        }
    }

    fn management_role(concurrency: Concurrency) -> ProviderRole {
        ProviderRole::ManagementSurface {
            operations: vec![
                ManagementOperation {
                    name: "usage.get".to_string(),
                    description: Some("Read usage.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: "usage.reset".to_string(),
                    description: Some("Reset usage.".to_string()),
                    kind: ManagementOperationKind::Mutate,
                },
            ],
            config_schema: json!({
                "type": "object",
                "properties": {
                    "provider": { "type": "string" }
                }
            }),
            observability: vec![],
            identity_scope: vec![],
            concurrency,
        }
    }

    /// A module that reports itself not ready is still advertised. `ready`
    /// flips during warm-up; filtering on it would make the module leave and
    /// rejoin the peer catalog on every warm-up, and each departure tears down
    /// the peer's provider re-export. See `local_module_from_catalog_entry`.
    ///
    /// The regression this catches: a mapper that returns `None` when
    /// `!entry.ready`. Adding that filter must turn this test red.
    #[test]
    fn a_not_ready_module_is_still_advertised_to_peers() {
        let module = local_module_from_catalog_entry(
            CatalogEntry::new(
                "warming",
                vec![management_role(Concurrency::ModuleManaged)],
                vec![],
            )
            .with_ready(false),
        );
        assert!(
            module.is_some(),
            "a module still warming must stay in the peer catalog"
        );
    }

    #[test]
    fn catalog_entry_maps_management_only_modules_without_concurrency() {
        let module = local_module_from_catalog_entry(CatalogEntry::new(
            "quota",
            vec![management_role(Concurrency::ModuleManaged)],
            vec![],
        ))
        .expect("management-only module should survive catalog mapping");

        assert_eq!(module.module_id, "quota");
        assert_eq!(module.concurrency, None);
        assert_eq!(
            module.management_concurrency,
            WireConcurrency::ModuleManaged
        );
        assert!(module.tools.is_empty());
        let management = module.management.expect("management surface");
        assert_eq!(management.operations.len(), 2);
        assert_eq!(management.operations[0].name, "usage.get");
        assert_eq!(management.operations[0].kind, WireOpKind::Query);
        assert_eq!(management.operations[1].kind, WireOpKind::Mutate);
        assert_eq!(
            management.config_schema["properties"]["provider"]["type"],
            "string"
        );
    }

    #[test]
    fn catalog_entry_merges_tool_and_management_roles() {
        let module = local_module_from_catalog_entry(CatalogEntry::new(
            "quota",
            vec![tool_role(), management_role(Concurrency::ModuleManaged)],
            vec![],
        ))
        .expect("mixed module should survive catalog mapping");

        assert_eq!(module.concurrency, Some(WireConcurrency::StatelessParallel));
        assert_eq!(
            module.management_concurrency,
            WireConcurrency::ModuleManaged
        );
        assert_eq!(module.tools.len(), 1);
        assert_eq!(module.tools[0].name, "read");
        assert!(module.management.is_some());
    }

    /// The daemon's `confirm_operations` lists the operations a trusted local
    /// app may confirm without a prompt. That is not what the peer catalog's
    /// `confirm` mark means (fed-wire §7.1), so a listed operation must reach
    /// a paired device unmarked.
    #[test]
    fn confirm_operations_never_mark_peer_catalog_operations() {
        let mut entry = serde_json::to_value(CatalogEntry::new(
            "quota",
            vec![management_role(Concurrency::ModuleManaged)],
            vec![],
        ))
        .unwrap();
        entry["confirm_operations"] = json!(["usage.get", "usage.reset"]);
        let body = serde_json::to_vec(
            &json!({"op": "catalog.list", "generation": 1, "modules": [entry], "subc_ops": []}),
        )
        .unwrap();
        let ClientControlResponse::CatalogList { modules, .. } =
            decode_catalog_response(&body).unwrap()
        else {
            panic!("catalog.list response expected");
        };
        let local: Vec<LocalModule> = modules
            .into_iter()
            .filter_map(local_module_from_catalog_entry)
            .collect();
        let own = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let key = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public()
            .to_hex();
        let profile = json!({
            "device_key_path": "unused-test-key",
            "expose_profiles": {"phone": {"expose": [
                {"module": "quota", "operation": "usage.get"},
                {"module": "quota", "operation": "usage.reset"}
            ]}},
            "peers": [{"name": "phone", "public_key_hex": key, "expose_profile": "phone",
                       "bind_identity": {"project_root": "/fixture", "session": "fixture"}}]
        });
        let peer = fed_core::profile::Profile::parse(&profile.to_string(), own)
            .unwrap()
            .peers
            .remove(0);
        let snapshot = fed_core::catalog::build_snapshot_with_exposure(
            &local,
            &peer,
            true,
            &peer.expose,
            None,
            true,
            true,
            true,
            false,
            false,
        );
        assert_eq!(
            snapshot["modules"][0]["management"]["operations"],
            json!([
                {"name": "usage.get", "kind": "query"},
                {"name": "usage.reset", "kind": "mutate"}
            ])
        );
    }

    #[test]
    fn catalog_entry_carries_operation_delivery_from_catalog_list() {
        let mut entry = serde_json::to_value(CatalogEntry::new(
            "quota",
            vec![management_role(Concurrency::ModuleManaged)],
            vec![],
        ))
        .unwrap();
        entry["operation_delivery"] = json!({"usage.get": "watch", "usage.later": "future"});
        let body = serde_json::to_vec(
            &json!({"op": "catalog.list", "generation": 1, "modules": [entry], "subc_ops": []}),
        )
        .unwrap();
        let ClientControlResponse::CatalogList { mut modules, .. } =
            decode_catalog_response(&body).unwrap()
        else {
            panic!("catalog.list response expected");
        };
        let module = local_module_from_catalog_entry(modules.remove(0)).unwrap();
        assert!(module.is_watch_operation("usage.get"));
        // An unknown delivery value is kept but isn't subscribable.
        assert_eq!(
            module
                .operation_delivery
                .get("usage.later")
                .map(String::as_str),
            Some("future")
        );
        assert!(!module.is_watch_operation("usage.later"));

        // A daemon that doesn't project the field leaves every op unary.
        let plain = local_module_from_catalog_entry(CatalogEntry::new(
            "quota",
            vec![management_role(Concurrency::ModuleManaged)],
            vec![],
        ))
        .unwrap();
        assert!(plain.operation_delivery.is_empty());
        assert!(!plain.is_watch_operation("usage.get"));
    }

    /// The framed-body-v1 manifest cases, projected as a `catalog.list` entry
    /// the way the daemon copies `operation_payload`. The daemon refuses the
    /// invalid manifests at HELLO; callosum still reads each invalid case as
    /// no declaration, so an operation never accepts payloads on a daemon
    /// that relayed one anyway.
    #[test]
    fn catalog_entry_payload_declarations_follow_the_manifest_vectors() {
        macro_rules! vector {
            ($name:literal) => {
                (
                    $name,
                    include_bytes!(concat!("../../../test-vectors/framed-body-v1/", $name))
                        .as_slice(),
                )
            };
        }
        let cases: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../test-vectors/framed-body-v1/cases.json"
        ))
        .unwrap();
        let files = [
            vector!("manifest-declared.json"),
            vector!("manifest-max-payload.json"),
            vector!("manifest-over-max-payload.json"),
            vector!("manifest-zero-payload-limit.json"),
            vector!("manifest-unknown-operation.json"),
            vector!("manifest-watch-payload.json"),
        ];
        let manifests = cases["manifests"].as_array().unwrap();
        assert_eq!(manifests.len(), files.len());
        for case in manifests {
            let name = case["file"].as_str().unwrap();
            let (_, bytes) = files
                .iter()
                .find(|(file, _)| *file == name)
                .unwrap_or_else(|| panic!("{name} is not loaded"));
            let manifest: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            let entry = json!({
                "module_id": manifest["module_id"],
                "module_version": manifest["module_version"],
                "roles": manifest["provides"],
                "control_ops": [],
                "operation_payload": manifest["operation_payload"],
                "operation_delivery": manifest.get("operation_delivery").cloned().unwrap_or(json!({})),
            });
            let body = serde_json::to_vec(
                &json!({"op": "catalog.list", "generation": 1, "modules": [entry], "subc_ops": []}),
            )
            .unwrap();
            let ClientControlResponse::CatalogList { mut modules, .. } =
                decode_catalog_response(&body).unwrap()
            else {
                panic!("catalog.list response expected");
            };
            let module = local_module_from_catalog_entry(modules.remove(0)).unwrap();
            let (op, declared) = manifest["operation_payload"]
                .as_object()
                .unwrap()
                .iter()
                .next()
                .unwrap();
            let accepted = module.payload_max_bytes(op);
            if case["error"].is_null() {
                assert_eq!(accepted, declared["max_bytes"].as_u64(), "{name}");
            } else {
                assert_eq!(accepted, None, "{name} ({})", case["error"]);
            }
        }
    }

    #[test]
    fn local_catalog_keeps_opaque_schema_numbers() {
        let schema = serde_json::json!({
            "type": "integer", "minimum": i64::MIN, "maximum": i64::MAX,
            "fraction": -0.125, "unsigned": u64::MAX
        });
        let mut body = serde_json::json!({
            "op": "catalog.list", "generation": 7, "subc_ops": [],
            "modules": [CatalogEntry::new(
                "opaque",
                vec![tool_role(), management_role(Concurrency::Serial)],
                vec![],
            )],
        });
        body["modules"][0]["roles"][0]["tools"][0]["schema"] = schema.clone();
        body["modules"][0]["roles"][1]["config_schema"] = schema.clone();
        let ClientControlResponse::CatalogList { modules, .. } =
            decode_catalog_response(&serde_json::to_vec(&body).unwrap()).unwrap()
        else {
            panic!("catalog.list response expected")
        };
        let local = local_module_from_catalog_entry(modules.into_iter().next().unwrap()).unwrap();
        assert_eq!(local.tools[0].schema, schema);
        assert_eq!(local.management.unwrap().config_schema, schema);
    }

    #[test]
    fn catalog_entry_missing_management_concurrency_is_serial() {
        let mut entry = serde_json::to_value(CatalogEntry::new(
            "quota",
            vec![management_role(Concurrency::ModuleManaged)],
            vec![],
        ))
        .unwrap();
        entry["roles"][0]
            .as_object_mut()
            .unwrap()
            .remove("concurrency");
        let body = serde_json::to_vec(
            &json!({"op": "catalog.list", "generation": 1, "modules": [entry], "subc_ops": []}),
        )
        .unwrap();
        let ClientControlResponse::CatalogList { mut modules, .. } =
            decode_catalog_response(&body).unwrap()
        else {
            panic!("catalog.list response expected");
        };
        let module = local_module_from_catalog_entry(modules.remove(0)).unwrap();
        assert_eq!(module.management_concurrency, WireConcurrency::Serial);
        let tools_only =
            local_module_from_catalog_entry(CatalogEntry::new("tools", vec![tool_role()], vec![]))
                .unwrap();
        assert_eq!(tools_only.management_concurrency, WireConcurrency::Serial);
        assert_eq!(
            tools_only.concurrency,
            Some(WireConcurrency::StatelessParallel)
        );
    }

    #[test]
    fn catalog_entry_preserves_present_module_version() {
        let module = local_module_from_catalog_entry(
            CatalogEntry::new("quota", vec![tool_role()], vec![])
                .with_module_version(Some("1.0.0".to_string())),
        )
        .expect("tool module should survive catalog mapping");

        assert_eq!(module.module_version, "1.0.0");
    }

    #[test]
    fn catalog_entry_uses_unversioned_for_daemon_predating_module_version() {
        let module =
            local_module_from_catalog_entry(CatalogEntry::new("quota", vec![tool_role()], vec![]))
                .expect("tool module should survive catalog mapping");

        assert_eq!(module.module_version, "unversioned");
    }

    #[test]
    fn catalog_entry_drops_non_federated_role_only_modules() {
        let module = local_module_from_catalog_entry(CatalogEntry::new(
            "pipeline",
            vec![ProviderRole::PipelineStage {
                stage: PipelineStageKind::Transform,
                applies_to: PipelineAppliesTo {
                    provider: "anthropic".to_string(),
                    model: "claude".to_string(),
                },
                interface: "iface".to_string(),
                declares_frozen_floor: false,
                needs_signals: vec![],
                conformance_class: "lossless".to_string(),
            }],
            vec![],
        ));

        assert!(module.is_none());
    }

    // A subscription the SDK dropped because callosum's own event buffer for
    // it filled is callosum falling behind the module, so it ends `lagged`;
    // only a route or connection loss is a module restart.
    #[test]
    fn sdk_backpressure_ends_lagged_and_route_loss_ends_module_restarted() {
        use crate::subscription::ModuleWatchEnd;
        assert!(matches!(
            module_watch_end(Ok(())),
            ModuleWatchEnd::Completed
        ));
        assert!(matches!(
            module_watch_end(Err(CallError::SubscriptionBackpressure(
                "subscription event channel filled".into()
            ))),
            ModuleWatchEnd::Backpressure
        ));
        assert!(matches!(
            module_watch_end(Err(CallError::OutcomeUnknown("route closed".into()))),
            ModuleWatchEnd::Lost(_)
        ));
        match module_watch_end(Err(CallError::Module(subc_protocol::ErrorBody::new(
            "fed_spoofed",
            "boom",
        )))) {
            ModuleWatchEnd::ModuleError(body) => {
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    body["code"], "fed_spoofed",
                    "rewrapping happens in the relay"
                );
            }
            other => panic!("expected a module error, got {other:?}"),
        }
    }
}

#[cfg(test)]
#[path = "subc_project_root_tests.rs"]
mod project_root_tests;

#[cfg(test)]
#[path = "subc_role_merge_tests.rs"]
mod role_merge_tests;

#[cfg(test)]
#[path = "subc/catalog_device_class_tests.rs"]
mod catalog_device_class_tests;
#[cfg(test)]
mod scoped_route_tests {
    use super::*;
    #[tokio::test]
    async fn scoped_watch_close_and_class_rebind_leave_other_scope_keys_open() {
        use subc_protocol::scope::ScopeSelector;
        let (dispatch, mut daemon) = scripted_daemon::start("scoped-watch-cache").await;
        let identity = BindIdentity::new("fed-phone:peer", "session:watch");
        let owner = subc_protocol::Principal::Reserved {
            module_id: "callosum".into(),
        };
        let first = ScopeSelector::new(owner.clone(), "fed-base:peer:pair", Some(1));
        let second = ScopeSelector::new(owner, "fed-base:peer:pair", Some(2));
        let mut watches = Vec::new();
        let mut channels = Vec::new();
        for scope in [Some(first.clone()), Some(second.clone()), None] {
            watches.push(
                dispatch
                    .subscribe_management(
                        "scoped-watch",
                        identity.clone(),
                        b"{}".to_vec(),
                        scope,
                        None,
                        None,
                        &tokio_util::sync::CancellationToken::new(),
                        &mut PeerDispatchTimings::new(),
                    )
                    .await
                    .unwrap(),
            );
            channels.push(daemon.next_of(FrameType::Request).await.header.channel);
        }
        assert_ne!(channels[0], channels[1]);
        assert_ne!(channels[1], channels[2]);
        assert_ne!(channels[0], channels[2]);
        dispatch
            .close_management_route("scoped-watch", identity.clone(), Some(first), None)
            .await;
        assert_eq!(
            daemon.next_of(FrameType::Goodbye).await.header.channel,
            channels[0]
        );
        let mut verified = identity.clone();
        verified.build_class = Some("phone".into());
        dispatch
            .rebind_route_for_build_class(
                &RouteTarget::ManagementSurface {
                    module_id: "scoped-watch".into(),
                },
                &verified,
                Some(&second),
                None,
            )
            .await;
        assert_eq!(
            daemon.next_of(FrameType::Goodbye).await.header.channel,
            channels[1]
        );
        dispatch
            .close_management_route("scoped-watch", identity, None, None)
            .await;
        assert_eq!(
            daemon.next_of(FrameType::Goodbye).await.header.channel,
            channels[2]
        );
        drop(watches);
    }
}

#[cfg(test)]
mod missing_claim_scope_regression_tests {
    use super::*;

    #[tokio::test]
    async fn federated_claim_regression_claimed_dispatch_cannot_fall_back_without_scopes() {
        let shared = ConsumerDispatchShared::disconnected();
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let dispatch = PeerDispatch::new(shared, BindIdentity::new("fed-computer:peer", "fed"))
            .with_federated_peer(peer);
        assert!(dispatch
            .prepare_claim("stub", CallSurfaceKind::Tool, None, None, 64, 32, None)
            .await
            .is_ok());
        for claim in [
            serde_json::json!({"kind":"agent","agent_id":"sage"}),
            serde_json::json!({"kind":"worker","owner_module_id":"prefrontal","worker_ref":"a".repeat(64)}),
            serde_json::json!({"kind":"run","agent_id":"sage"}),
            serde_json::json!({"kind":"flow","flow_id":"digest","flow_version":1,"flow_install_id":"install","flow_code_hash":"a".repeat(64)}),
        ] {
            let result = dispatch
                .prepare_claim(
                    "stub",
                    CallSurfaceKind::Tool,
                    Some(&claim),
                    None,
                    64,
                    32,
                    None,
                )
                .await;
            let code = match result {
                Err(code) => code,
                Ok(_) => "claimless-fallback",
            };
            assert_eq!(
                code, "fed_claim_unsupported",
                "a claim cannot become peer-level authority when scope placement is unavailable"
            );
        }
    }
}
