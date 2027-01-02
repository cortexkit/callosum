use super::*;
#[cfg(feature = "fault-hooks")]
use crate::reexport::ManifestCache;
use crate::{
    reexport::{reexport_manifest, sdk_operation, sdk_tool},
    subc::{to_subc_execution_mode, to_subc_operation_kind},
};
use fed_core::catalog::JsonDocument;
use subc_protocol::manifest::{
    Concurrency, ExecutionMode, ManagementOperationKind, ModuleManifest, ProviderRole,
};

/// What a module of another computer offers, as that computer said last: which
/// names are reads and which are changes, and which operations are watches.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct ModuleOffer {
    pub(super) tool_modes: HashMap<String, WireExecutionMode>,
    pub(super) ops_modes: HashMap<String, WireOpKind>,
    pub(super) watch_ops: HashSet<String>,
}

impl ModuleOffer {
    pub(super) fn of(module: &RemoteModule) -> Self {
        Self {
            tool_modes: module
                .tools
                .iter()
                .map(|tool| (tool.name.clone(), tool.execution_mode))
                .collect(),
            ops_modes: module
                .management
                .iter()
                .flat_map(|management| &management.operations)
                .map(|operation| (operation.name.clone(), operation.kind))
                .collect(),
            watch_ops: module
                .operation_delivery
                .iter()
                .filter(|(_, delivery)| delivery.as_str() == "watch")
                .map(|(name, _)| name.clone())
                .collect(),
        }
    }
}

/// The offer that the handler of a registered module goes by. A new one takes
/// the place of the old one as a whole, and a call takes it once at its start,
/// so no call sees a part of a change.
pub(super) struct CurrentOffer(StdMutex<Arc<ModuleOffer>>);

impl CurrentOffer {
    pub(super) fn new(offer: ModuleOffer) -> Arc<Self> {
        Arc::new(Self(StdMutex::new(Arc::new(offer))))
    }

    pub(super) fn get(&self) -> Arc<ModuleOffer> {
        Arc::clone(&crate::lock_poison::lock(&self.0))
    }

    fn set(&self, offer: ModuleOffer) {
        *crate::lock_poison::lock(&self.0) = Arc::new(offer);
    }

    #[cfg(test)]
    pub(super) fn change(&self, change: impl FnOnce(&mut ModuleOffer)) {
        let mut offer = ModuleOffer::clone(&self.get());
        change(&mut offer);
        self.set(offer);
    }
}

/// The peer's offered roles and deliveries, before filtering for this registration.
struct ManifestList(Arc<RemoteModule>);

/// What the daemon holds fixed for as long as a registration lives. A
/// `catalog.update` can add and remove names and change their descriptions and
/// schemas. The daemon refuses one that has another set of role kinds, another
/// concurrency, or another kind for a name that it has ever seen on this
/// registration. An update has no place at all for which operations are watches.
struct RegisteredList {
    tools: Option<Concurrency>,
    management: Option<(Concurrency, JsonDocument)>,
    watches: HashSet<String>,
    tool_kinds: HashMap<String, ExecutionMode>,
    operation_kinds: HashMap<String, ManagementOperationKind>,
}

#[derive(Default)]
struct SentNames {
    tools: Vec<(String, ExecutionMode)>,
    operations: Vec<(String, ManagementOperationKind)>,
}

impl RegisteredList {
    /// `manifest` is the one that is sent in the HELLO.
    fn new(manifest: &ModuleManifest, module: &RemoteModule) -> Self {
        let mut registered = Self {
            tools: None,
            management: None,
            watches: manifest
                .operation_delivery
                .iter()
                .filter(|(_, delivery)| delivery.is_watch())
                .map(|(name, _)| name.clone())
                .collect(),
            tool_kinds: HashMap::new(),
            operation_kinds: HashMap::new(),
        };
        for role in &manifest.provides {
            match role {
                ProviderRole::ToolProvider { concurrency, .. } => {
                    registered.tools = Some(concurrency.clone())
                }
                ProviderRole::ManagementSurface { concurrency, .. } => {
                    let schema = &module
                        .management
                        .as_ref()
                        .expect("translated management surface")
                        .config_schema;
                    registered.management = Some((concurrency.clone(), schema.clone()));
                }
                _ => {}
            }
        }
        registered.remember(registered.new_names(&manifest.provides));
        registered
    }

    /// The daemon has taken these roles. It keeps the kinds of removed names,
    /// too, because a caller may still have the older list.
    fn remember(&mut self, names: SentNames) {
        self.tool_kinds.extend(names.tools);
        self.operation_kinds.extend(names.operations);
    }

    fn new_names(&self, sent: &[ProviderRole]) -> SentNames {
        let mut names = SentNames::default();
        for role in sent {
            match role {
                ProviderRole::ToolProvider { tools, .. } => names.tools.extend(
                    tools
                        .iter()
                        .filter(|tool| !self.tool_kinds.contains_key(&tool.name))
                        .map(|tool| (tool.name.clone(), tool.execution_mode)),
                ),
                ProviderRole::ManagementSurface { operations, .. } => names.operations.extend(
                    operations
                        .iter()
                        .filter(|op| !self.operation_kinds.contains_key(&op.name))
                        .map(|operation| (operation.name.clone(), operation.kind.clone())),
                ),
                _ => {}
            }
        }
        names
    }

    fn tool_matches(&self, tool: &fed_core::catalog::RemoteTool) -> bool {
        self.tool_kinds
            .get(&tool.name)
            .is_none_or(|kind| *kind == to_subc_execution_mode(tool.execution_mode))
    }

    fn operation_matches(
        &self,
        module: &RemoteModule,
        op: &fed_core::catalog::ManagementOp,
    ) -> bool {
        let watch = module
            .operation_delivery
            .get(&op.name)
            .is_some_and(|delivery| delivery == "watch");
        self.watches.contains(&op.name) == watch
            && self
                .operation_kinds
                .get(&op.name)
                .is_none_or(|kind| *kind == to_subc_operation_kind(op.kind))
    }

    fn carries(&self, module: &RemoteModule) -> bool {
        let has_tools = !module.tools.is_empty() && module.concurrency.is_some();
        self.tools.is_some() == has_tools
            && self.management.is_some() == module.management.is_some()
            && (!has_tools || module.tools.iter().all(|tool| self.tool_matches(tool)))
            && module
                .management
                .iter()
                .flat_map(|surface| &surface.operations)
                .all(|op| self.operation_matches(module, op))
    }

    /// Build the part of `module` that this registration can carry for the SDK.
    ///
    /// A name whose kind or delivery isn't the registered one is left out, so
    /// that the daemon never lists a change as a read or a watch as a plain
    /// call. A registered role stays, without names if need be.
    fn fit(&self, module: &RemoteModule, tools_enabled: bool) -> Vec<ProviderRole> {
        let mut roles = Vec::new();
        if let Some(concurrency) = &self.tools {
            let tools = if tools_enabled && module.concurrency.is_some() {
                module
                    .tools
                    .iter()
                    .filter(|tool| self.tool_matches(tool))
                    .map(sdk_tool)
                    .collect()
            } else {
                Vec::new()
            };
            roles.push(ProviderRole::ToolProvider {
                tools,
                identity_scope: vec![],
                concurrency: concurrency.clone(),
                emits_push: false,
                sub_supervises: false,
            });
        }
        if let Some((concurrency, initial_schema)) = &self.management {
            let operations = module
                .management
                .iter()
                .flat_map(|surface| &surface.operations)
                .filter(|op| self.operation_matches(module, op))
                .map(sdk_operation)
                .collect();
            let schema = module
                .management
                .as_ref()
                .map_or(initial_schema, |surface| &surface.config_schema);
            roles.push(ProviderRole::ManagementSurface {
                operations,
                config_schema: schema.to_value(),
                observability: vec![],
                identity_scope: vec![],
                concurrency: concurrency.clone(),
            });
        }
        roles
    }
}

pub(super) struct DrainingRegistration {
    generation: u64,
    _catalog: Arc<ProviderCatalog>,
    task: tokio_util::task::AbortOnDropHandle<()>,
    stop: Option<ModuleStopHandle>,
}

fn log_serve_loop_end(error: &impl std::fmt::Display) {
    tracing::warn!(target: "runtime", %error, "re-export provider serve loop ended");
}

impl DrainingRegistration {
    fn new(entry: ProviderEntry) -> Self {
        Self {
            generation: entry.authority_generation,
            _catalog: entry.catalog,
            task: entry.task,
            stop: entry.stop,
        }
    }

    async fn stop(&mut self, deadline: tokio::time::Instant) {
        if let Some(stop) = &self.stop {
            stop.stop();
        } else {
            // The test stand-in has no transport to drain.
            self.task.abort();
        }
        if tokio::time::timeout_at(deadline, &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
        }
    }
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

    fn abandon_without_fencing_session(mut self) {
        if let Some(task_abort) = self.task_abort.take() {
            self.admission.freeze_provider(self.generation);
            self.admission.force_cancel_provider(self.generation);
            task_abort.abort();
            retire_abandoned_provider_without_session_close(
                Arc::clone(&self.admission),
                self.generation,
            );
        } else {
            self.admission.abandon_provider(self.generation);
        }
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

impl ProviderReconcileResult {
    pub(super) fn retry_registration(self) -> bool {
        // A session-replacement refusal describes stale input, not a local
        // registration failure. The replacement peer session resends its catalog;
        // retrying the old snapshot would apply superseded exposure to the new epoch.
        self == Self::RegistrationFailed
    }
}

impl StagedProviderReconcile {
    pub(super) fn authority_generations(&self) -> impl Iterator<Item = u64> + '_ {
        self.spawned
            .iter()
            .map(|(_, spawned)| spawned.entry.authority_generation)
    }

    pub(super) fn abandon_without_fencing_session(self) {
        for (_, spawned) in self.spawned {
            drop(spawned.entry);
            spawned.registration.abandon_without_fencing_session();
        }
    }
}

impl Drop for ProviderTaskTermination {
    fn drop(&mut self) {
        if self.admission.provider_task_terminated(self.generation) {
            if let Some((owner, module)) = self.repair.take() {
                // Do not keep a peer alive just because one of its providers
                // was still connected when the peer runtime shut down.
                if let (Ok(runtime), Some(owner)) =
                    (tokio::runtime::Handle::try_current(), owner.upgrade())
                {
                    runtime.spawn(owner.repair_terminated_provider(module, self.generation));
                }
            }
        }
    }
}

impl<F> ProviderServeTask<F> {
    pub(super) fn new(inner: F, termination: ProviderTaskTermination) -> Self {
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

#[async_trait::async_trait]
impl ProviderModuleHandle for ModuleHandle {
    async fn catalog_update(
        &self,
        provides: Vec<subc_protocol::manifest::ProviderRole>,
    ) -> Result<(), String> {
        ModuleHandle::catalog_update(self, provides)
            .await
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
impl FakeProviderModuleHandle {
    fn new(manifest: &ModuleManifest, daemon: Arc<FakeDaemonLists>) -> Self {
        let handle = Self {
            seen: StdMutex::new(HashMap::new()),
            daemon,
        };
        handle.take(manifest.provides.clone()).unwrap();
        handle
    }

    /// Refuse what the real daemon refuses, going by the JSON form of the roles
    /// so that a mistake in the code under test can't hide itself here.
    fn take(&self, provides: Vec<ProviderRole>) -> Result<(), String> {
        let roles = serde_json::to_value(&provides).unwrap();
        let mut fixed = HashMap::new();
        for role in roles.as_array().unwrap() {
            let kind = role["role"].as_str().unwrap();
            fixed.insert(format!("role {kind}"), role["concurrency"].clone());
            for (list, member) in [("tools", "execution_mode"), ("operations", "kind")] {
                for item in role[list].as_array().into_iter().flatten() {
                    let name = item["name"].as_str().unwrap();
                    fixed.insert(format!("{list} {name}"), item[member].clone());
                }
            }
        }
        let mut seen = self.seen.lock().unwrap();
        let roles = |of: &HashMap<String, serde_json::Value>| {
            of.keys()
                .filter(|key| key.starts_with("role "))
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        if !seen.is_empty() && roles(&seen) != roles(&fixed) {
            return Err("catalog_update_frozen_field: role kinds".into());
        }
        if let Some((name, _)) = fixed
            .iter()
            .find(|(name, kind)| seen.get(*name).is_some_and(|known| known != *kind))
        {
            return Err(format!("catalog_update_frozen_field: {name}"));
        }
        seen.extend(fixed);
        self.daemon.lists.lock().unwrap().push(provides);
        Ok(())
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl ProviderModuleHandle for FakeProviderModuleHandle {
    async fn catalog_update(
        &self,
        provides: Vec<subc_protocol::manifest::ProviderRole>,
    ) -> Result<(), String> {
        if self.daemon.refuses.load(Ordering::Relaxed) {
            return Err("the daemon refuses updates".into());
        }
        self.take(provides)
    }
}

pub(super) struct ProviderCatalog {
    handle: Box<dyn ProviderModuleHandle>,
    settings: Option<watch::Receiver<Option<crate::settings::Settings>>>,
    // Both the peer catalog and the local setting can change the daemon's list.
    // Wait for the daemon to acknowledge each update before sending another.
    state: Mutex<ProviderCatalogState>,
}

struct ProviderCatalogState {
    /// The peer's list that the daemon took last, before tools were hidden.
    peer: ManifestList,
    registered: RegisteredList,
    published_tools_enabled: bool,
}

impl ProviderCatalogState {
    fn new(module: &Arc<RemoteModule>, manifest: &ModuleManifest, tools_enabled: bool) -> Self {
        Self {
            peer: ManifestList(Arc::clone(module)),
            registered: RegisteredList::new(manifest, module),
            published_tools_enabled: tools_enabled,
        }
    }
}

/// Keeps the catalog-owned portions of one peer's pending and applied state
/// alive for the allocation test, without starting daemon connections.
#[cfg(feature = "fault-hooks")]
#[doc(hidden)]
pub struct RetainedPeerCatalog {
    pending: Arc<[Arc<RemoteModule>]>,
    cache: ManifestCache,
    _applied: Vec<(ProviderCatalogState, ModuleOffer)>,
}

#[cfg(feature = "fault-hooks")]
impl RetainedPeerCatalog {
    pub fn new(fingerprint: &str, modules: Vec<RemoteModule>) -> Self {
        let pending: Arc<[_]> = modules.into_iter().map(Arc::new).collect();
        let mut cache = ManifestCache::default();
        let (_, mut manifests) =
            preflight_manifests(&mut cache, fingerprint, pending.iter()).unwrap();
        let _applied = pending
            .iter()
            .map(|module| {
                let manifest = manifests.remove(&module.module_id).unwrap();
                (
                    ProviderCatalogState::new(module, &manifest, true),
                    ModuleOffer::of(module),
                )
            })
            .collect();
        Self {
            pending,
            cache,
            _applied,
        }
    }

    pub fn preflight_again(&mut self, fingerprint: &str) -> usize {
        preflight_manifests(&mut self.cache, fingerprint, self.pending.iter())
            .unwrap()
            .0
    }
}

fn hide_remote_tools(roles: &mut [ProviderRole]) {
    for role in roles {
        if let ProviderRole::ToolProvider { tools, .. } = role {
            // The daemon fixes role kinds at registration. Keep the role and
            // its routes even when the list is empty.
            tools.clear();
        }
    }
}

impl ProviderCatalog {
    fn new(
        handle: Box<dyn ProviderModuleHandle>,
        settings: Option<watch::Receiver<Option<crate::settings::Settings>>>,
        state: ProviderCatalogState,
    ) -> Arc<Self> {
        Arc::new(Self {
            handle,
            settings,
            state: Mutex::new(state),
        })
    }

    fn tools_enabled(&self) -> bool {
        crate::settings::AccessSettings::from_live(self.settings.as_ref()).remote_tools_enabled
    }

    /// Send the daemon what the registration can carry of `peer`, and return
    /// the new kinds it has now seen.
    async fn publish(
        &self,
        registered: &RegisteredList,
        peer: &ManifestList,
        tools_enabled: bool,
    ) -> Result<SentNames, String> {
        let roles = registered.fit(&peer.0, tools_enabled);
        let names = registered.new_names(&roles);
        self.handle.catalog_update(roles).await?;
        Ok(names)
    }

    /// Whether this registration can carry all of `peer`.
    async fn carries(&self, peer: &ManifestList) -> bool {
        self.state.lock().await.registered.carries(&peer.0)
    }

    async fn share_unchanged(&self, peer: ManifestList) {
        let mut state = self.state.lock().await;
        if !Arc::ptr_eq(&state.peer.0, &peer.0) && state.peer.0 == peer.0 {
            state.peer = peer;
        }
    }

    async fn update(&self, peer: ManifestList) -> Result<(), String> {
        let mut state = self.state.lock().await;
        let tools_enabled = self.tools_enabled();
        let sent = self
            .publish(&state.registered, &peer, tools_enabled)
            .await?;
        state.registered.remember(sent);
        state.peer = peer;
        state.published_tools_enabled = tools_enabled;
        Ok(())
    }

    async fn update_visibility(&self) -> Result<(), String> {
        let mut state = self.state.lock().await;
        let tools_enabled = self.tools_enabled();
        if state.published_tools_enabled != tools_enabled {
            let sent = self
                .publish(&state.registered, &state.peer, tools_enabled)
                .await?;
            state.registered.remember(sent);
            state.published_tools_enabled = tools_enabled;
        }
        Ok(())
    }

    async fn follow_settings(&self, peer: &str, module: &str) {
        let mut settings = self.settings.clone();
        loop {
            // Also check once after HELLO, in case the value changed while
            // registration was in flight.
            if let Err(error) = self.update_visibility().await {
                tracing::warn!(target: "runtime", peer_id = peer, module_name = module, %error,
                    "catalog update for a re-exported module failed");
                tokio::time::sleep(Duration::from_secs(5)).await;
            } else {
                crate::settings::changed(&mut settings).await;
            }
        }
    }
}

/// Turn a manifest preflight into the translated manifests, or into the
/// health refusal reason when the catalog must not be applied: when a
/// manifest cannot be serialized, or when their total size is over the
/// per-peer manifest byte cap.
pub(super) fn manifest_preflight_outcome(
    preflight: Result<
        (
            usize,
            HashMap<String, subc_protocol::manifest::ModuleManifest>,
        ),
        serde_json::Error,
    >,
    fingerprint: &str,
) -> Result<HashMap<String, subc_protocol::manifest::ModuleManifest>, String> {
    let (manifest_bytes, manifests) = match preflight {
        Ok(preflight) => preflight,
        Err(error) => {
            tracing::error!(target: "runtime", peer_id = fingerprint, %error,
                "translated manifest serialization failed");
            return Err(
                "catalog_local_refusal:translated_manifest_serialization_failed".to_string(),
            );
        }
    };
    if manifest_bytes > CLASS_B_MANIFEST_BYTES_PER_PEER {
        let violation = CatalogCapViolation {
            dimension: "translated_manifest_bytes",
            observed: manifest_bytes,
            limit: CLASS_B_MANIFEST_BYTES_PER_PEER,
        };
        return Err(format!("catalog_local_refusal:{violation}"));
    }
    Ok(manifests)
}

impl ProviderSet {
    // Each argument is a piece of the peer link this set's handlers share;
    // the link builds them once and passes each along unchanged.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        shared: Arc<Shared>,
        fingerprint: String,
        session: PeerLinkHandle,
        admission: Arc<PeerAdmission>,
        outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
        mutating_lane: Arc<Mutex<()>>,
        live_recovery: LiveRecovery,
        peer: &Peer,
        owner: std::sync::Weak<PeerLink>,
    ) -> Self {
        Self {
            owner,
            peer_name: peer.name.clone(),
            shared,
            fingerprint,
            session,
            admission: Arc::clone(&admission),
            outbound,
            default_deadline_ms: peer.default_deadline_ms,
            roster: (admission.roster_version(), admission.is_computer()),
            mutating_lane,
            live_recovery,
            last_applied_generation: None,
            providers: HashMap::new(),
            manifest_cache: Default::default(),
            #[cfg(test)]
            after_provider_attached: StdMutex::new(None),
            #[cfg(test)]
            after_provider_drain_started: StdMutex::new(None),
            #[cfg(test)]
            fake_provider_spawn: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fake_daemon: Arc::default(),
            #[cfg(test)]
            registration_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            reconcile_generations: StdMutex::new(Vec::new()),
            #[cfg(test)]
            registration_probe: None,
        }
    }

    pub(super) fn invalidate_terminated_registration(
        &mut self,
        module: &str,
        generation: u64,
    ) -> bool {
        if self
            .providers
            .get(module)
            .is_none_or(|entry| entry.authority_generation != generation)
        {
            return false;
        }
        self.admission.freeze_provider(generation);
        self.providers.remove(module);
        self.last_applied_generation = None;
        true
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

    pub(super) async fn invalidate_roster(&mut self, entry: RosterEntry) {
        self.roster = (
            entry.roster_version,
            entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer),
        );
        self.last_applied_generation = None;
        if !self.roster.1 {
            self.withdraw_all_for_roster().await;
        }
    }

    async fn withdraw_all_for_roster(&mut self) {
        let mut withdrawing = Vec::new();
        for (id, entry) in self.providers.drain() {
            let generation = entry.authority_generation;
            self.admission.freeze_provider(generation);
            withdrawing.push((id, DrainingRegistration::new(entry)));
        }
        let settle_by = tokio::time::Instant::now() + PROVIDER_DRAIN_DEADLINE;
        join_all(withdrawing.iter().map(|(_, registration)| {
            tokio::time::timeout_at(
                settle_by,
                self.admission
                    .wait_provider_work_quiescent(registration.generation),
            )
        }))
        .await;
        // The SDK needs the connection alive to write accepted replies and
        // send its registration GOODBYE. The stop phase has its own bound.
        let stop_by = tokio::time::Instant::now() + PROVIDER_SESSION_LOSS_STOP_BUDGET;
        join_all(
            withdrawing
                .iter_mut()
                .map(|(_, registration)| registration.stop(stop_by)),
        )
        .await;
        for (id, registration) in withdrawing {
            let generation = registration.generation;
            let admission = Arc::clone(&self.admission);
            tokio::spawn(async move {
                admission.wait_provider_fully_quiescent(generation).await;
                let _ = admission.retire_provider(generation);
            });
            tracing::info!(target: "runtime", peer_id = %self.fingerprint, module_name = %id,
                "re-export withdrawn after membership drain");
        }
        self.shared
            .health
            .release_catalog_modules(&self.fingerprint);
    }

    /// Take a registration out of the set and stop it from taking new calls.
    fn retire_registration(
        &mut self,
        remote_id: String,
        reason: &'static str,
        replacing: bool,
    ) -> PendingProviderDrain {
        let generation = self.providers[&remote_id].authority_generation;
        let handoff = RemovedProviderGuard::new(Arc::clone(&self.admission), generation);
        let entry = self
            .providers
            .remove(&remote_id)
            .expect("retired provider must still be present");
        self.begin_provider_drain(remote_id, entry, reason, replacing, handoff)
    }

    /// Bring a registered module up to the peer's newest list. Returns false if
    /// the registration has to be replaced now.
    ///
    /// Names come and go in place. Everything that the daemon holds fixed for a
    /// registration needs a new one, and taking the old one away cuts off the
    /// calls that run on it. So that waits until no call runs, for at most as
    /// long as a call may take.
    async fn follow_list(&mut self, remote_id: &str, module: &Arc<RemoteModule>) -> bool {
        let call_limit = Duration::from_millis(
            self.session
                .limits()
                .map_or(self.default_deadline_ms, |limits| {
                    limits.default_deadline_ms
                }),
        );
        let Some(entry) = self.providers.get_mut(remote_id) else {
            return false;
        };
        let generation = entry.authority_generation;
        if self.admission.provider_serve_terminated(generation) || entry.task.is_finished() {
            return false;
        }
        // A `catalog.update` carries names, descriptions and schemas only.
        // Module version, roles, capacities and identity are deliberately not
        // updatable in place: a version change IS a new build declaring itself,
        // and re-registration is the ceremony that already exists for that. So
        // a version change must end in a replacement rather than being plumbed
        // through this call; extending the update to carry a version would
        // defeat the guarantee that a registered manifest describes one build.
        // While the replacement waits for running calls, the old registration
        // carries the newer list under its old version. That is the one time
        // when the two don't belong together: it is bounded, callers go by names
        // and kinds, and the only other way is to refuse new calls or to cut off
        // the running ones.
        let list = ManifestList(Arc::clone(module));
        let mut fits = module.module_version == entry.module_version
            && module.concurrency == entry.concurrency
            && entry.catalog.carries(&list).await;
        if !fits && self.admission.freeze_idle_provider(generation) {
            return false;
        }
        let hash = module_hash(module);
        let offer = ModuleOffer::of(module);
        if hash != entry.modules_hash || offer != *entry.offer.get() {
            // The handler goes first. A read that became a change must go out as
            // a change from now on, whatever the daemon still lists.
            entry.offer.set(offer);
            match entry.catalog.update(list).await {
                Ok(()) => entry.modules_hash = hash,
                Err(error) => {
                    fits = false;
                    tracing::warn!(target: "runtime", peer_id = %self.fingerprint,
                        module_name = %remote_id, %error,
                        "catalog update for a re-exported module failed; registering it again when no call runs");
                }
            }
        } else {
            entry.catalog.share_unchanged(list).await;
        }
        if fits {
            entry.replacement = None;
            return true;
        }
        let session = self.admission.session_generation();
        let now = tokio::time::Instant::now();
        let waiting = entry
            .replacement
            .filter(|replacement| replacement.session == session);
        let replacement = waiting.unwrap_or(WaitingReplacement {
            session,
            by: now + call_limit * 2 + ANSWER_GRACE,
        });
        if replacement.by <= now || self.admission.freeze_idle_provider(generation) {
            return false;
        }
        entry.replacement = Some(replacement);
        if waiting.is_none() {
            tracing::info!(target: "runtime", peer_id = %self.fingerprint,
                module_name = %remote_id,
                "a re-exported module is registered again when its running calls have ended");
        }
        true
    }

    /// Keep the registrations as they are because the peer's list can't be
    /// used here. A replacement that waited belonged to an older list.
    fn refuse_list(&mut self, reason: String) -> ProviderReconcileStage {
        for entry in self.providers.values_mut() {
            entry.replacement = None;
        }
        tracing::warn!(target: "runtime", peer_id = %self.fingerprint,
            name = %self.peer_name, detail = %reason,
            "a peer's catalog was refused locally");
        self.shared.health.set_catalog_refusal_for_peer(
            self.admission
                .health
                .as_ref()
                .expect("peer admission carries its health identity")
                .1,
            Some(reason),
        );
        ProviderReconcileStage::Ignored
    }

    /// The registrations that wait to be replaced, and until when at most.
    pub(super) fn waiting_replacements(&self) -> Vec<(u64, tokio::time::Instant)> {
        self.providers
            .values()
            .filter_map(|entry| {
                entry
                    .replacement
                    .map(|replacement| (entry.authority_generation, replacement.by))
            })
            .collect()
    }

    fn begin_provider_drain(
        &self,
        remote_id: String,
        entry: ProviderEntry,
        reason: &'static str,
        replacing: bool,
        handoff: RemovedProviderGuard,
    ) -> PendingProviderDrain {
        let generation = entry.authority_generation;
        self.admission.freeze_provider(generation);
        PendingProviderDrain {
            remote_id,
            generation,
            reason,
            replacing,
            registration: DrainingRegistration::new(entry),
            handoff,
        }
    }

    /// Stage one translated snapshot without exposing new providers.
    ///
    /// Drains and in-place catalog updates happen before the asynchronous provider
    /// registrations finish and therefore cannot be rolled back. The caller must
    /// revalidate the session epoch before activating staged registrations or
    /// advancing `last_applied_generation`.
    pub(super) async fn stage_reconcile(
        &mut self,
        generation: u64,
        modules: &[Arc<RemoteModule>],
    ) -> ProviderReconcileStage {
        #[cfg(test)]
        crate::lock_poison::lock(&self.reconcile_generations).push(generation);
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
                return ProviderReconcileStage::Ignored;
            }
        }
        let mut registration_failed = false;
        let incoming: HashMap<String, &Arc<RemoteModule>> = modules
            .iter()
            .filter(|module| reexportable_for_peer(&self.fingerprint, self.roster.1, module))
            .map(|module| (module.module_id.clone(), module))
            .collect();
        let mut manifests = match manifest_preflight_outcome(
            preflight_manifests(
                &mut self.manifest_cache,
                &self.fingerprint,
                incoming.values().copied(),
            ),
            &self.fingerprint,
        ) {
            Ok(manifests) => manifests,
            Err(reason) => return self.refuse_list(reason),
        };
        let catalog_reservation = match self
            .shared
            .health
            .reserve_catalog_modules(&self.fingerprint, incoming.len())
        {
            Ok(reservation) => reservation,
            Err(violation) => {
                return self.refuse_list(format!("catalog_local_refusal:{violation}"));
            }
        };

        let removed: Vec<String> = self
            .providers
            .keys()
            .filter(|id| !incoming.contains_key(*id))
            .cloned()
            .collect();
        let mut spawn_ids = HashSet::new();
        let mut drains = Vec::new();
        for (id, module) in &incoming {
            if !self.providers.contains_key(id) {
                spawn_ids.insert(id.clone());
            } else if !self.follow_list(id, module).await {
                drains.push(self.retire_registration(id.clone(), "catalog re-registration", true));
                spawn_ids.insert(id.clone());
            }
        }

        // Remove and freeze every old generation before any drain wait. Otherwise a
        // later module in this snapshot can keep accepting work during earlier waits.
        for id in removed {
            drains.push(self.retire_registration(id, "module gone", false));
        }

        let drain_results = if drains.is_empty() {
            Vec::new()
        } else {
            let graceful_deadline = tokio::time::Instant::now() + PROVIDER_DRAIN_DEADLINE;
            #[cfg(test)]
            self.wait_after_provider_drain_started().await;
            let forced = join_all(drains.iter().map(|drain| async {
                tokio::time::timeout_at(
                    graceful_deadline,
                    self.admission
                        .wait_provider_work_quiescent(drain.generation),
                )
                .await
                .is_err()
            }))
            .await;
            for (drain, force) in drains.iter().zip(&forced) {
                if *force {
                    self.admission.force_cancel_provider(drain.generation);
                }
            }
            // Stop every registration after settlement, not before. The SDK
            // still has to write accepted callers' replies and the GOODBYE.
            let stop_by = tokio::time::Instant::now() + PROVIDER_SESSION_LOSS_STOP_BUDGET;
            join_all(
                drains
                    .iter_mut()
                    .map(|drain| drain.registration.stop(stop_by)),
            )
            .await;
            let settle_by = tokio::time::Instant::now() + PROVIDER_FORCE_CANCEL_SETTLE_BUDGET;
            let admission = &self.admission;
            join_all(drains.iter().zip(forced).map(|(drain, force)| async move {
                tokio::time::timeout_at(
                    settle_by,
                    admission.wait_provider_fully_quiescent(drain.generation),
                )
                .await
                .ok()
                .map(|()| force)
            }))
            .await
        };

        for (drain, force_cancelled) in drains.into_iter().zip(drain_results) {
            let PendingProviderDrain {
                remote_id,
                generation,
                reason,
                replacing,
                registration: _,
                handoff,
            } = drain;
            let drained = match force_cancelled {
                Some(force_cancelled) => {
                    if force_cancelled {
                        tracing::warn!(target: "runtime", peer_id = %self.fingerprint,
                            module_name = %remote_id, detail = %reason,
                            "the drain deadline of a re-export elapsed; accepted handlers were force-cancelled");
                    }
                    self.admission.retire_provider(generation)
                }
                None => {
                    defer_provider_replacement(Arc::clone(&self.admission), generation);
                    false
                }
            };
            handoff.commit();

            if replacing {
                if !drained {
                    spawn_ids.remove(&remote_id);
                    tracing::warn!(target: "runtime", peer_id = %self.fingerprint,
                        module_name = %remote_id,
                        "re-export remains deferred until old-generation recovery quiesces");
                }
            } else {
                tracing::info!(target: "runtime", peer_id = %self.fingerprint,
                    module_name = %remote_id,
                    "re-export withdrawn because its module is gone");
            }
        }

        // Providers can connect and register independently. Keep each new
        // connection's cleanup guard until the caller checks the session and
        // membership generations again and activates the whole staged set.
        let registrations = incoming
            .into_iter()
            .filter_map(|(id, module)| {
                spawn_ids.contains(&id).then(|| {
                    let manifest = manifests
                        .remove(&id)
                        .unwrap_or_else(|| reexport_manifest(&self.fingerprint, module));
                    (id, module, manifest)
                })
            })
            .collect::<Vec<_>>();
        let providers = &*self;
        let registrations = registrations
            .into_iter()
            .map(|(id, module, manifest)| async move {
                let result = providers.spawn_provider(&id, module, manifest).await;
                (id, result)
            })
            .collect::<Vec<_>>();
        let mut registrations = futures_util::stream::iter(registrations)
            .buffer_unordered(PROVIDER_REGISTRATION_CONCURRENCY);
        let mut spawned = Vec::new();
        while let Some((id, result)) = registrations.next().await {
            match result {
                Ok(provider) => spawned.push((id, provider)),
                Err(e) => {
                    registration_failed = true;
                    // While this process drains or tears down for a restart,
                    // the daemon refuses new registrations (`claim_unavailable`)
                    // and the next process registers these providers itself, so
                    // the failure is expected. Otherwise both callers retry: a
                    // live session reconciles again and logs an error after its
                    // third try, and an away peer's stored catalog is restored
                    // later. So a single failure is never an error.
                    if self.shared.shutdown.is_cancelled()
                        || self.shared.health.serving_drain().is_draining()
                    {
                        tracing::debug!(target: "runtime", peer_id = %self.fingerprint,
                            module_name = %id, error = %e,
                            "re-export provider not registered while stopping");
                    } else {
                        tracing::warn!(target: "runtime", peer_id = %self.fingerprint,
                            module_name = %id, error = %e,
                            "re-export provider failed to register, will retry");
                    }
                }
            }
        }

        ProviderReconcileStage::Prepared(StagedProviderReconcile {
            generation,
            spawned,
            registration_failed,
            catalog_reservation,
        })
    }

    pub(super) fn commit_staged_reconcile(
        &mut self,
        staged: StagedProviderReconcile,
    ) -> ProviderReconcileResult {
        let StagedProviderReconcile {
            generation,
            spawned,
            registration_failed,
            catalog_reservation,
        } = staged;
        for (id, spawned) in spawned {
            self.providers.insert(id, spawned.entry);
            spawned.registration.commit();
        }
        catalog_reservation.commit(self.providers.len());
        self.shared.health.set_catalog_refusal_for_peer(
            self.admission
                .health
                .as_ref()
                .expect("peer admission carries peer identity")
                .1,
            None,
        );
        if registration_failed {
            ProviderReconcileResult::RegistrationFailed
        } else if self
            .providers
            .values()
            .any(|entry| entry.replacement.is_some())
        {
            // The same list is looked at again when the wait is over.
            ProviderReconcileResult::ReplacementWaits
        } else {
            self.last_applied_generation = Some(generation);
            ProviderReconcileResult::Applied
        }
    }

    /// Register one `fed:<fp>:<module>` provider connection.
    async fn spawn_provider(
        &self,
        remote_id: &str,
        module: &Arc<RemoteModule>,
        mut manifest: subc_protocol::manifest::ModuleManifest,
    ) -> Result<SpawnedProvider, String> {
        let registered_module_version = manifest.module_version.clone();
        let offer = CurrentOffer::new(ModuleOffer::of(module));
        let local_membership_generation = self
            .admission
            .local_membership
            .gate_with_barrier()
            .generation;
        let Some(authority_generation) = self.admission.try_register_provider() else {
            return Err("peer authority refused provider registration".to_string());
        };
        #[cfg(test)]
        self.registration_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut registration =
            ProviderRegistrationGuard::new(Arc::clone(&self.admission), authority_generation);
        #[cfg(test)]
        if let Some(probe) = self.registration_probe.as_ref() {
            probe.entered.fetch_add(1, Ordering::Relaxed);
            probe.release.acquire().await.unwrap().forget();
        }
        let handler = Arc::new(ReexportHandler {
            session: self.session.clone(),
            admission: Arc::clone(&self.admission),
            settings: self.shared.settings.clone(),
            health: Arc::clone(&self.shared.health),
            peer_name: self.peer_name.clone(),
            outbound: Arc::clone(&self.outbound),
            store: Arc::clone(&self.shared.store),
            peer_fp: self.fingerprint.clone(),
            this_computer: fed_core::causes::target(
                &self.shared.keypair.public().fingerprint(),
                crate::pairing_qr::system_computer_name().as_deref(),
            ),
            remote_module: remote_id.to_string(),
            route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
            route_claims: StdMutex::default(),
            claim_names: Some(Arc::clone(&self.shared.dispatch)),
            vault_callers: StdMutex::new(HashSet::new()),
            offer: Arc::clone(&offer),
            mutating_lane: Arc::clone(&self.mutating_lane),
            live_recovery: self.live_recovery.clone(),
            deadline_ms: self.default_deadline_ms,
            provider_generation: authority_generation,
            #[cfg(test)]
            metadata_parse_count: AtomicU64::new(0),
        });
        let inventory_registration = self
            .shared
            .dispatch
            .remote_provider_registrations
            .register(Arc::clone(&handler));
        let settings = self.shared.settings.clone();
        let published_tools_enabled =
            crate::settings::AccessSettings::from_live(settings.as_ref()).remote_tools_enabled;
        if !published_tools_enabled {
            hide_remote_tools(&mut manifest.provides);
        }
        let catalog_state = ProviderCatalogState::new(module, &manifest, published_tools_enabled);
        #[cfg(test)]
        if self
            .fake_provider_spawn
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let termination = ProviderTaskTermination {
                admission: Arc::clone(&self.admission),
                generation: authority_generation,
                repair: None,
            };
            let task = tokio::spawn(ProviderServeTask::new(
                async move {
                    let _inventory_registration = inventory_registration;
                    std::future::pending::<()>().await;
                },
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
                    module_version: registered_module_version.clone(),
                    catalog: ProviderCatalog::new(
                        Box::new(FakeProviderModuleHandle::new(
                            &manifest,
                            Arc::clone(&self.fake_daemon),
                        )),
                        settings,
                        catalog_state,
                    ),
                    task: tokio_util::task::AbortOnDropHandle::new(task),
                    stop: None,
                    concurrency: module.concurrency,
                    offer,
                    replacement: None,
                    authority_generation,
                },
                registration,
            });
        }

        let stop = ModuleStopHandle::new();
        let (handle, serve_future) = match ServeOptions::default()
            .with_stop_handle(stop.clone())
            // The SDK uses this budget once for handlers and once for the writer.
            .with_writer_drain_timeout(PROVIDER_SESSION_LOSS_STOP_BUDGET / 2)
            .serve_with_handle(
                &self.shared.connection_file,
                manifest,
                reexport::SharedProviderHandler(handler),
            )
            .await
        {
            Ok(Some(provider)) => provider,
            Ok(None) => return Err("re-export provider stopped before registration".into()),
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
            repair: Some((self.owner.clone(), remote_id.to_owned())),
        };
        let catalog = ProviderCatalog::new(Box::new(handle), settings, catalog_state);
        // The daemon fixes a registration's roles, so one without tools never
        // gets any later.
        let follow_settings = !module.tools.is_empty();
        let peer = self.fingerprint.clone();
        let module_id = remote_id.to_owned();
        let task = tokio::spawn(ProviderServeTask::new(
            {
                let catalog = Arc::clone(&catalog);
                async move {
                    let _inventory_registration = inventory_registration;
                    let watch_settings = async {
                        if follow_settings {
                            catalog.follow_settings(&peer, &module_id).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    };
                    tokio::select! {
                        result = serve_future => {
                            if let Err(e) = result {
                                log_serve_loop_end(&e);
                            }
                        }
                        () = watch_settings => {}
                    }
                }
            },
            termination,
        ));
        registration.attach_task(&task);
        #[cfg(test)]
        self.wait_after_provider_attached().await;
        tracing::info!(target: "runtime", peer_id = %self.fingerprint, module_name = %remote_id,
            "re-export registered");
        Ok(SpawnedProvider {
            entry: ProviderEntry {
                modules_hash: module_hash(module),
                module_version: registered_module_version,
                catalog,
                task: tokio_util::task::AbortOnDropHandle::new(task),
                stop: Some(stop),
                concurrency: module.concurrency,
                offer,
                replacement: None,
                authority_generation,
            },
            registration,
        })
    }

    pub(super) async fn teardown_all(&mut self, mode: ProviderStopMode) {
        let deadline = tokio::time::Instant::now() + PROVIDER_SESSION_LOSS_STOP_BUDGET;
        let mut stopping = Vec::new();
        for (id, entry) in self.providers.drain() {
            let generation = entry.authority_generation;
            self.admission.freeze_provider(generation);
            self.admission.force_cancel_provider(generation);
            match (mode, entry.stop) {
                (ProviderStopMode::FlushReplies, Some(stop)) => {
                    // When the handler returns a re-exported watch's terminal
                    // (for example `fed_subscription_ended` after the session
                    // closed), the SDK has only queued it. Let the SDK write it
                    // to the local caller before the registration closes.
                    stop.stop();
                    stopping.push(entry.task);
                }
                _ => entry.task.abort(),
            }
            drop(entry.catalog);
            let admission = Arc::clone(&self.admission);
            tokio::spawn(async move {
                admission.wait_provider_fully_quiescent(generation).await;
                let _ = admission.retire_provider(generation);
            });
            tracing::info!(target: "runtime", peer_id = %self.fingerprint, module_name = %id,
                "re-export retiring because its session was lost");
        }
        self.last_applied_generation = None;
        self.shared
            .health
            .release_catalog_modules(&self.fingerprint);
        // Give the registrations one shared deadline; dropping the handles
        // aborts any task the SDK did not stop in time.
        let _ = join_all(
            stopping
                .iter_mut()
                .map(|task| tokio::time::timeout_at(deadline, task)),
        )
        .await;
    }
}

#[cfg(test)]
pub(super) async fn drain_provider_generation(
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

/// In the background, wait until every accepted handler and mutation guard of
/// `generation` has finished, then retire it. If this call retired it, close the
/// bound session so the next session's catalog replay installs the fresh provider.
pub(super) fn defer_provider_replacement(admission: Arc<PeerAdmission>, generation: u64) {
    tokio::spawn(async move {
        admission.wait_provider_fully_quiescent(generation).await;
        if admission.retire_provider(generation) {
            // Fence only after retirement. The next session's catalog replay can
            // then activate instead of being consumed by the draining generation.
            admission.close("provider drain quiesced; catalog replay required");
        }
    });
}

fn retire_abandoned_provider_without_session_close(admission: Arc<PeerAdmission>, generation: u64) {
    tokio::spawn(async move {
        // A replacement session is already bound, so `defer_provider_replacement`
        // is unsafe here: that helper closes the currently bound session to force a
        // replay. Wait for safe retirement without fencing the replacement session.
        admission.wait_provider_fully_quiescent(generation).await;
        let _ = admission.retire_provider(generation);
    });
}

/// Drain independent generations against one grace window and one force-cancel window,
/// waiting for each generation's accepted handlers and mutation guards to finish.
/// Each result is graceful (`Some(false)`), force-cancelled (`Some(true)`), or
/// unacknowledged (`None`): the force-cancel request did not reach observable
/// quiescence within the bounded acknowledgement budget, so the caller must defer
/// fresh-provider exposure.
#[cfg(test)]
async fn drain_provider_requests_batch(
    admission: &Arc<PeerAdmission>,
    generations: &[u64],
    graceful_deadline: Instant,
    forced_budget: Duration,
) -> Vec<Option<bool>> {
    let graceful = join_all(generations.iter().map(|&generation| async move {
        tokio::time::timeout_at(
            graceful_deadline.into(),
            admission.wait_provider_fully_quiescent(generation),
        )
        .await
        .is_ok()
    }))
    .await;

    let mut results = vec![None; generations.len()];
    let mut still_live = Vec::new();
    for (index, completed) in graceful.into_iter().enumerate() {
        if completed {
            results[index] = Some(false);
        } else {
            still_live.push((index, generations[index]));
        }
    }
    for (_, generation) in &still_live {
        admission.force_cancel_provider(*generation);
    }

    let forced_deadline = Instant::now() + forced_budget;
    let forced = join_all(still_live.iter().map(|&(_, generation)| async move {
        tokio::time::timeout_at(
            forced_deadline.into(),
            admission.wait_provider_fully_quiescent(generation),
        )
        .await
        .is_ok()
    }))
    .await;
    for ((index, _), completed) in still_live.into_iter().zip(forced) {
        if completed {
            results[index] = Some(true);
        }
    }
    results
}

#[cfg(test)]
pub(super) async fn drain_provider_requests(
    admission: &Arc<PeerAdmission>,
    generation: u64,
    graceful_deadline: Instant,
    forced_budget: Duration,
) -> Option<bool> {
    drain_provider_requests_batch(admission, &[generation], graceful_deadline, forced_budget)
        .await
        .into_iter()
        .next()
        .expect("single provider drain must return one result")
}

pub(super) fn module_hash(module: &RemoteModule) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    module.module_id.hash(&mut hasher);
    module.module_version.hash(&mut hasher);
    module.operation_delivery.hash(&mut hasher);
    if !module.tools.is_empty() {
        format!("{:?}", module.concurrency).hash(&mut hasher);
        for tool in &module.tools {
            tool.name.hash(&mut hasher);
            tool.description.hash(&mut hasher);
            format!("{:?}", tool.execution_mode).hash(&mut hasher);
            tool.schema.as_str().hash(&mut hasher);
        }
    }
    if let Some(management) = module.management.as_ref() {
        for operation in &management.operations {
            operation.name.hash(&mut hasher);
            format!("{:?}", operation.kind).hash(&mut hasher);
        }
        management.config_schema.as_str().hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(test)]
#[path = "providers_tests.rs"]
mod catalog_fit_tests;
