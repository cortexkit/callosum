use super::*;
use subc_protocol::manifest::ProviderRole;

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
            task: tokio_util::task::AbortOnDropHandle::new(entry.task),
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
#[async_trait::async_trait]
impl ProviderModuleHandle for FakeProviderModuleHandle {
    async fn catalog_update(
        &self,
        _provides: Vec<subc_protocol::manifest::ProviderRole>,
    ) -> Result<(), String> {
        Ok(())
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
    peer_roles: Vec<ProviderRole>,
    published_tools_enabled: bool,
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

    async fn publish(
        &self,
        peer_roles: &[ProviderRole],
        tools_enabled: bool,
    ) -> Result<(), String> {
        let mut roles = peer_roles.to_vec();
        if !tools_enabled {
            hide_remote_tools(&mut roles);
        }
        self.handle.catalog_update(roles).await
    }

    async fn update_metadata(&self, peer_roles: Vec<ProviderRole>) -> Result<(), String> {
        let mut state = self.state.lock().await;
        let tools_enabled = self.tools_enabled();
        self.publish(&peer_roles, tools_enabled).await?;
        state.peer_roles = peer_roles;
        state.published_tools_enabled = tools_enabled;
        Ok(())
    }

    async fn update_visibility(&self) -> Result<(), String> {
        let mut state = self.state.lock().await;
        let tools_enabled = self.tools_enabled();
        if state.published_tools_enabled != tools_enabled {
            self.publish(&state.peer_roles, tools_enabled).await?;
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
        modules: &[RemoteModule],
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
        let incoming: HashMap<String, &RemoteModule> = modules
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
            Err(reason) => {
                self.shared.health.set_catalog_refusal_for_peer(
                    self.admission
                        .health
                        .as_ref()
                        .expect("peer admission carries its health identity")
                        .1,
                    Some(reason.clone()),
                );
                tracing::warn!(target: "runtime", peer_id = %self.fingerprint,
                    name = %self.peer_name, detail = %reason,
                    "a peer's catalog was refused locally");
                return ProviderReconcileStage::Ignored;
            }
        };
        let catalog_reservation = match self
            .shared
            .health
            .reserve_catalog_modules(&self.fingerprint, incoming.len())
        {
            Ok(reservation) => reservation,
            Err(violation) => {
                let reason = format!("catalog_local_refusal:{violation}");
                self.shared.health.set_catalog_refusal_for_peer(
                    self.admission
                        .health
                        .as_ref()
                        .expect("peer admission carries peer identity")
                        .1,
                    Some(reason.clone()),
                );
                tracing::warn!(target: "runtime", peer_id = %self.fingerprint,
                    name = %self.peer_name, detail = %reason,
                    "a peer's catalog was refused locally");
                return ProviderReconcileStage::Ignored;
            }
        };

        let removed: Vec<String> = self
            .providers
            .keys()
            .filter(|id| !incoming.contains_key(*id))
            .cloned()
            .collect();
        let mut replacement_ids = HashSet::new();
        let mut spawn_ids = HashSet::new();
        for (id, module) in &incoming {
            let hash = module_hash(module);
            match self.providers.get(id) {
                Some(entry)
                    if !self
                        .admission
                        .provider_serve_terminated(entry.authority_generation)
                        && !entry.task.is_finished()
                        && provider_snapshot_unchanged(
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
                    if !self
                        .admission
                        .provider_serve_terminated(entry.authority_generation)
                        && !entry.task.is_finished()
                        && module.module_version == entry.module_version
                        && module.concurrency == entry.concurrency
                        && module.operation_delivery == entry.operation_delivery
                        && provider_modes_unchanged(
                            &entry.tool_modes,
                            &entry.ops_modes,
                            module,
                        ) =>
                {
                    // catalog.update carries descriptions and schemas only. Module
                    // version, roles, capacities and identity are deliberately not
                    // updatable in place: a version change IS a new build declaring
                    // itself, and re-registration is the ceremony that already exists
                    // for that. So a version change must fall through to replacement
                    // rather than being plumbed through this call — extending the
                    // update to carry a version would defeat the guarantee that a
                    // registered manifest describes one build.
                    // Captured mutability must likewise stay unchanged here.
                    let provides = manifests[id].provides.clone();
                    let update = entry.catalog.update_metadata(provides).await;
                    match update {
                        Ok(()) => {
                            self.providers.get_mut(id).unwrap().modules_hash = hash;
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(target: "runtime", peer_id = %self.fingerprint,
                                module_name = %id, error = %e,
                                "catalog update for a re-exported module failed; registering it again");
                        }
                    }
                }
                Some(_) => {}
                None => {
                    spawn_ids.insert(id.clone());
                    continue;
                }
            }
            replacement_ids.insert(id.clone());
            spawn_ids.insert(id.clone());
        }

        // Remove and freeze every old generation before any drain wait. Otherwise a
        // later module in this snapshot can keep accepting work during earlier waits.
        let mut drains = Vec::with_capacity(removed.len() + replacement_ids.len());
        for id in removed {
            let generation = self.providers[&id].authority_generation;
            let handoff = RemovedProviderGuard::new(Arc::clone(&self.admission), generation);
            let entry = self
                .providers
                .remove(&id)
                .expect("removed provider must still be present");
            drains.push(self.begin_provider_drain(id, entry, "module gone", false, handoff));
        }
        for id in replacement_ids {
            let generation = self.providers[&id].authority_generation;
            let handoff = RemovedProviderGuard::new(Arc::clone(&self.admission), generation);
            let entry = self
                .providers
                .remove(&id)
                .expect("replacement provider must still be present");
            drains.push(self.begin_provider_drain(
                id,
                entry,
                "catalog re-registration",
                true,
                handoff,
            ));
        }

        let drain_results = if drains.is_empty() {
            Vec::new()
        } else {
            let graceful_deadline = Instant::now() + PROVIDER_DRAIN_DEADLINE;
            #[cfg(test)]
            self.wait_after_provider_drain_started().await;
            let forced = join_all(drains.iter().map(|drain| async {
                tokio::time::timeout_at(
                    graceful_deadline.into(),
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
                        .expect("preflight manifest must exist");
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
                    // live session reconciles again and logs an error only once
                    // its retries run out, and an away peer's stored catalog is
                    // restored later. So a single failure is never an error.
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
        } else {
            self.last_applied_generation = Some(generation);
            ProviderReconcileResult::Applied
        }
    }

    /// Register one `fed:<fp>:<module>` provider connection.
    async fn spawn_provider(
        &self,
        remote_id: &str,
        module: &RemoteModule,
        mut manifest: subc_protocol::manifest::ModuleManifest,
    ) -> Result<SpawnedProvider, String> {
        let registered_module_version = manifest.module_version.clone();
        let (tool_modes, ops_modes) = provider_modes(module);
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
            remote_module: remote_id.to_string(),
            route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
            route_claims: StdMutex::default(),
            claim_names: Some(Arc::clone(&self.shared.dispatch)),
            vault_callers: StdMutex::new(HashSet::new()),
            tool_modes: tool_modes.clone(),
            ops_modes: ops_modes.clone(),
            watch_ops: module
                .operation_delivery
                .iter()
                .filter(|(_, delivery)| delivery.as_str() == "watch")
                .map(|(name, _)| name.clone())
                .collect(),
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
        let catalog_state = ProviderCatalogState {
            peer_roles: manifest.provides.clone(),
            published_tools_enabled,
        };
        if !published_tools_enabled {
            hide_remote_tools(&mut manifest.provides);
        }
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
                    operation_delivery: module.operation_delivery.clone(),
                    modules_hash: module_hash(module),
                    module_version: registered_module_version.clone(),
                    catalog: ProviderCatalog::new(
                        Box::new(FakeProviderModuleHandle),
                        settings,
                        catalog_state,
                    ),
                    task,
                    stop: None,
                    concurrency: module.concurrency,
                    tool_modes,
                    ops_modes,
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
        let follow_settings = !tool_modes.is_empty();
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
                operation_delivery: module.operation_delivery.clone(),
                modules_hash: module_hash(module),
                module_version: registered_module_version,
                catalog,
                task,
                stop: Some(stop),
                concurrency: module.concurrency,
                tool_modes,
                ops_modes,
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
                    stopping.push(tokio_util::task::AbortOnDropHandle::new(entry.task));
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

pub(super) fn provider_modes(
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

pub(super) fn provider_snapshot_unchanged(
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
