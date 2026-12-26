use super::*;

/// What this computer knows about the modules that another one offers it. An empty list of
/// modules means "it offers none" only while this is [`Self::Known`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum ModuleList {
    /// The stored list hasn't been looked for yet since the start.
    #[default]
    NotTried,
    /// There is no list, or its modules couldn't be registered here.
    Unknown,
    Known,
}

#[derive(Default)]
pub(super) struct MachineScopes {
    pub(super) scopes: VecDeque<subc_protocol::scope::ScopeStamp>,
    routes: HashMap<(u64, subc_client_rs::RouteHandle), subc_protocol::scope::ScopeStamp>,
    post_lane: Arc<Mutex<()>>,
    last_change: Option<&'static str>,
    revision: u64,
    #[cfg(test)]
    pub(super) notice_client: Option<Arc<dyn crate::subc::LocalManagementCall>>,
}

impl MachineScopes {
    fn touch(&mut self, scope: subc_protocol::scope::ScopeStamp) {
        self.scopes
            .retain(|old| old.owner != scope.owner || old.scope_ref != scope.scope_ref);
        self.scopes.push_back(scope);
        if self.scopes.len() > 64 {
            self.scopes.pop_front();
        }
    }

    fn eligible(scope: &subc_protocol::scope::ScopeStamp) -> bool {
        use subc_protocol::{scope::ScopeKind, Principal};
        scope.owner_authorized
            && matches!(&scope.owner, Principal::Reserved { module_id } if module_id == "prefrontal")
            && matches!(scope.kind, ScopeKind::Head | ScopeKind::Worker)
            && scope.attributes.flow_id.is_none()
            && scope.attributes.run_id.is_none()
    }
}

impl PeerAdmission {
    pub(super) fn module_list(&self) -> ModuleList {
        *crate::lock_poison::lock(&self.module_list)
    }

    pub(super) fn set_module_list(&self, list: ModuleList) {
        let before = std::mem::replace(&mut *crate::lock_poison::lock(&self.module_list), list);
        if before != list {
            self.publish_remote_providers_change();
        }
    }

    pub(super) fn track_machine_route(
        &self,
        generation: u64,
        handle: subc_client_rs::RouteHandle,
        scope: Option<&subc_protocol::scope::ScopeStamp>,
    ) {
        if !self.is_computer() {
            return;
        }
        let mut scopes = self
            .machine_scopes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        scopes.routes.remove(&(generation, handle));
        if let Some(scope) = scope.filter(|scope| MachineScopes::eligible(scope)) {
            scopes.routes.insert((generation, handle), scope.clone());
            scopes.touch(scope.clone());
        }
    }

    pub(super) fn touch_machine_route(&self, generation: u64, handle: subc_client_rs::RouteHandle) {
        let mut scopes = self
            .machine_scopes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(scope) = scopes.routes.get(&(generation, handle)).cloned() {
            scopes.touch(scope);
        }
    }

    pub(super) fn forget_machine_route(
        &self,
        generation: u64,
        handle: subc_client_rs::RouteHandle,
    ) {
        self.machine_scopes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .routes
            .remove(&(generation, handle));
    }

    pub(super) fn forget_machine_provider(&self, generation: u64) {
        self.machine_scopes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .routes
            .retain(|(provider, _), _| *provider != generation);
    }

    pub(super) fn is_computer(&self) -> bool {
        self.roster_entry().is_some_and(|entry| {
            entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer)
        })
    }

    /// Calls also check the provider generation; inventory reports the peer's state
    /// even when it has no registered modules.
    pub(super) fn computer_away_since_ms(&self, provider_generation: Option<u64>) -> Option<u64> {
        let _barrier = self.local_membership.admission_barrier();
        let state = self.lock_state();
        if !self.local_membership.gate().allows_new
            || state.tombstoned
            || state.membership_latched
            || !state.roster_entry.as_ref().is_some_and(|entry| {
                entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer)
            })
            || provider_generation.is_some_and(|generation| {
                !state.providers.get(&generation).is_some_and(|provider| {
                    matches!(
                        provider.lifecycle,
                        ProviderLifecycle::Active | ProviderLifecycle::Away
                    )
                })
            })
        {
            return None;
        }
        state.away_since_ms
    }

    pub(super) fn away_error(
        &self,
        generation: u64,
        machine: &str,
    ) -> Option<subc_client_rs::HandlerOutcome> {
        let since = self.computer_away_since_ms(Some(generation))?;
        // Every re-exported call asks, and the peer is almost never away. Read
        // its current display name, which takes the shared health lock, only
        // when there is an error to name it in.
        let current_name = self
            .health
            .as_ref()
            .and_then(|(health, peer, _)| health.peer_name(*peer));
        let machine = current_name.as_deref().unwrap_or(machine);
        Some(subc_client_rs::HandlerOutcome::ErrorWithDetail {
            code: "fed_peer_away".into(),
            message: format!("“{machine}” is away. Calls to its modules fail until it reconnects."),
            detail: serde_json::json!({"machine": machine, "away_since_ms": since}),
        })
    }
}

impl PeerLink {
    pub(super) async fn repair_away_catalog(&self) {
        let Some((peer, store)) = self.admission.exposure_context.as_ref() else {
            return;
        };
        let peer = *peer;
        let store = Arc::clone(store);
        if let Ok(Ok(Some((body, since)))) =
            run_blocking("reload away provider catalog", move || {
                store.peer_catalog(peer)
            })
            .await
        {
            // A repair may race a WAN reconnect. Unlike startup restoration,
            // its failure must not discard that session's catalog or providers.
            if self.restore_away_catalog_body(&body, since).await.is_ok() {
                self.admission.set_module_list(ModuleList::Known);
            }
        }
    }

    pub(super) fn machine_notice(&self, change: &'static str) {
        let client = Arc::clone(&self.shared.dispatch) as Arc<dyn crate::subc::LocalManagementCall>;
        self.admission.notice_machine(client, &self.peer_fp, change);
    }
}

impl PeerAdmission {
    pub(super) fn notice_machine(
        self: &Arc<Self>,
        client: Arc<dyn crate::subc::LocalManagementCall>,
        fingerprint: &str,
        change: &'static str,
    ) {
        #[cfg(test)]
        let client = self
            .machine_scopes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .notice_client
            .clone()
            .unwrap_or(client);
        let machine = self
            .health
            .as_ref()
            .map(|(health, peer, name)| health.peer_name(*peer).unwrap_or_else(|| name.clone()))
            .unwrap_or_else(|| fingerprint.to_owned());
        self.spawn_machine_notice(client, fingerprint, machine, change);
    }
}

impl PeerAdmission {
    pub(super) fn spawn_machine_notice(
        self: &Arc<Self>,
        client: Arc<dyn crate::subc::LocalManagementCall>,
        fingerprint: &str,
        machine: String,
        change: &'static str,
    ) {
        let (scopes, lane, revision) = {
            let mut tracked = self
                .machine_scopes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if tracked.last_change == Some(change) {
                return;
            }
            tracked.last_change = Some(change);
            tracked.revision = tracked.revision.wrapping_add(1);
            (
                tracked.scopes.clone(),
                Arc::clone(&tracked.post_lane),
                tracked.revision,
            )
        };
        if scopes.is_empty() {
            return;
        }
        let admission = Arc::clone(self);
        let replace_key = format!("callosum:machine:{fingerprint}");
        let text = match change {
            "away" => {
                format!("“{machine}” is away. Calls to its modules fail until it reconnects.")
            }
            "back" => format!("“{machine}” is back."),
            "unpaired" => format!("“{machine}” was unpaired from this computer."),
            _ => return,
        };
        // The daemon credits acknowledged re-export binds to callosum itself
        // (subconscious/docs/federation.md, scoped re-export service credit).
        // Prefrontal validates the exact live epoch before insertion; its published
        // test-vectors/agent-inbox-v1/posts.json supplies this scope/notice shape.
        // Quiet delivery means `ride`, not wake, per Attention in
        // commons/crates/cortexkit-role-agent-inbox/src/post.rs.
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), async move {
                let _serial = lane.lock().await;
                if admission
                    .machine_scopes
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .revision
                    != revision
                {
                    return;
                }
                join_all(scopes.into_iter().map(|scope| {
                    let client = Arc::clone(&client);
                    let admission = Arc::clone(&admission);
                    let replace_key = replace_key.clone();
                    let text = text.clone();
                    async move {
                    let body = serde_json::json!({"method":"inbox.post","params":{
                        "scope":{"scope_ref":scope.scope_ref,"epoch":scope.scope_epoch},
                        "notice":{"idempotency_key":format!("callosum:{}", uuid::Uuid::new_v4()),
                            "replace_key":replace_key,"attention":"ride","content":{"text":text}}
                    }});
                    let result = client
                        .call_management_with_error(
                            "prefrontal",
                            body.to_string().into_bytes(),
                            Duration::from_secs(1),
                        )
                        .await;
                    let ended = match result {
                        Err(error) => error.code.as_deref() == Some("scope_ended"),
                        Ok(body) => serde_json::from_slice::<serde_json::Value>(&body)
                            .ok().is_some_and(|reply| reply["error"]["code"] == "scope_ended"),
                    };
                    if ended {
                            admission
                                .machine_scopes
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .scopes
                                .retain(|old| {
                                    old.scope_ref != scope.scope_ref
                                        || old.scope_epoch != scope.scope_epoch
                                });
                    }
                    }
                })).await;
            })
            .await;
        });
    }
}

/// What startup restoration did with the peer's stored catalog.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AwayRestore {
    /// Restored, absent, or discarded as invalid: nothing more to do.
    Settled,
    /// A local failure (a store read or a provider registration) stopped
    /// restoration. The stored catalog is kept; the caller retries later.
    RetryLater,
}

/// When to retry restoring a stored catalog after a local failure. The delay
/// doubles from 5 s up to 5 min, so a lasting local fault costs little while
/// a passing one clears quickly.
pub(super) struct AwayRestoreRetry {
    at: tokio::time::Instant,
    delay: Duration,
}

impl AwayRestoreRetry {
    const FIRST: Duration = Duration::from_secs(5);
    const MAX: Duration = Duration::from_secs(300);

    pub(super) fn new() -> Self {
        Self {
            at: tokio::time::Instant::now() + Self::FIRST,
            delay: Self::FIRST,
        }
    }

    pub(super) fn due(&self) -> bool {
        tokio::time::Instant::now() >= self.at
    }

    pub(super) fn back_off(&mut self) {
        self.delay = (self.delay * 2).min(Self::MAX);
        self.at = tokio::time::Instant::now() + self.delay;
    }
}

enum RestoreError {
    /// The stored catalog or the peer's authority no longer allows restoring it.
    Invalid(String),
    /// This computer failed locally; the stored catalog itself is still valid.
    Local(String),
}

impl PeerLink {
    pub(super) async fn restore_away_catalog(&self) -> Result<AwayRestore, String> {
        if !self.admission.is_computer() {
            self.admission.set_module_list(ModuleList::Unknown);
            return Ok(AwayRestore::Settled);
        }
        let (store, peer) = self
            .admission
            .exposure_context
            .as_ref()
            .map(|(peer, store)| (Arc::clone(store), *peer))
            .ok_or("computer catalog has no store")?;
        let restored = async {
            let stored = run_blocking("restore peer catalog", move || store.peer_catalog(peer))
                .await
                .map_err(|error| RestoreError::Local(error.to_string()))?
                .map_err(|error| RestoreError::Local(error.to_string()))?;
            let Some((body, since)) = stored else {
                return Ok(ModuleList::Unknown);
            };
            self.restore_away_catalog_body(&body, since).await?;
            Ok(ModuleList::Known)
        }
        .await;
        match restored {
            Ok(list) => {
                self.admission.set_module_list(list);
                Ok(AwayRestore::Settled)
            }
            Err(RestoreError::Local(error)) => {
                tracing::warn!(target: "runtime", peer_id = %self.peer_fp, %error,
                    "a peer's stored catalog is not restored yet");
                self.teardown_providers().await;
                Ok(AwayRestore::RetryLater)
            }
            Err(RestoreError::Invalid(error)) => {
                // A previously accepted catalog can become invalid after an upgrade.
                // Discard only that peer's cache so the next live catalog can repair it.
                tracing::warn!(target: "runtime", peer_id = %self.peer_fp, %error,
                    "discarding a peer's stored catalog");
                self.forget_catalog().await;
                self.teardown_providers().await;
                Ok(AwayRestore::Settled)
            }
        }
    }

    async fn restore_away_catalog_body(&self, body: &[u8], since: u64) -> Result<(), RestoreError> {
        let modules = self
            .translate_catalog(body, CatalogSource::Stored)
            .await
            .map_err(|error| RestoreError::Invalid(error.to_string()))?;
        let _processing = self.catalog_processing.lock().await;
        if self.admission.lock_state().session.is_some() {
            return Err(RestoreError::Invalid("peer is no longer away".into()));
        }
        let mut providers = ProviderSetLease::take(&self.providers);
        let stage = providers.providers_mut().stage_reconcile(0, &modules).await;
        let ProviderReconcileStage::Prepared(staged) = stage else {
            return Err(RestoreError::Invalid(
                "stored catalog could not be reconciled".into(),
            ));
        };
        if staged.registration_failed {
            return Err(RestoreError::Local(
                "stored catalog provider registration failed".into(),
            ));
        }
        {
            let _barrier = self.admission.local_membership.admission_barrier();
            let mut state = self.admission.lock_state();
            if state.tombstoned
                || state.membership_latched
                || !self.admission.local_membership.gate().allows_new
                || state.session.is_some()
                || !state.roster_entry.as_ref().is_some_and(|entry| {
                    entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer)
                })
            {
                drop(state);
                staged.abandon_without_fencing_session();
                return Err(RestoreError::Invalid(
                    "stored catalog authority changed before restoration".into(),
                ));
            }
            if staged.authority_generations().any(|generation| {
                state
                    .providers
                    .get(&generation)
                    .is_none_or(|provider| provider.serve_terminated)
            }) {
                return Err(RestoreError::Local(
                    "re-export registration ended during away restoration".into(),
                ));
            }
            for generation in staged.authority_generations() {
                state
                    .providers
                    .get_mut(&generation)
                    .expect("staged provider")
                    .lifecycle = ProviderLifecycle::Away;
            }
            providers.providers_mut().commit_staged_reconcile(staged);
            state.away_since_ms = Some(since);
        }
        if let Some((health, peer, _)) = &self.admission.health {
            if let Some(entry) = health
                .peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get_mut(peer)
            {
                entry.away_since_ms = Some(since);
            }
        }
        self.shared.health.remote_providers_changed();
        Ok(())
    }

    pub(super) async fn forget_catalog(&self) {
        self.admission.set_module_list(ModuleList::Unknown);
        self.admission.lock_state().away_since_ms = None;
        self.shared.health.remote_providers_changed();
        if let Some((peer, store)) = self.admission.exposure_context.as_ref() {
            let peer = *peer;
            let store = Arc::clone(store);
            let result = run_blocking("delete peer catalog", move || {
                store.delete_peer_catalog(peer)
            })
            .await
            .map_err(|error| error.to_string())
            .and_then(|result| result.map_err(|error| error.to_string()));
            if let Err(error) = result {
                // The stored list isn't used for a device that isn't a paired
                // computer, so a full or busy disk is no reason to end the
                // connections of all other devices. It is deleted the next time
                // this device is unpaired or sends a list that is refused.
                tracing::error!(target: "runtime", peer_id = %self.peer_fp, %error,
                    "could not delete the stored modules of a computer");
            }
        }
    }

    pub(super) async fn mark_catalog_away(&self, peer: PublicKey) {
        let since = self.shared.health.away_since_for_peer(peer);
        self.admission.lock_state().away_since_ms = Some(since);
        self.shared.health.remote_providers_changed();
        self.machine_notice("away");
        let store = Arc::clone(&self.shared.store);
        let result = run_blocking("mark peer catalog away", move || {
            store.mark_peer_catalog_away(peer, since)
        })
        .await;
        if !matches!(result, Ok(Ok(()))) {
            // The time is kept in memory, and it only shows since when the
            // computer is away. The next time it goes away writes again.
            tracing::error!(target: "runtime", peer_id = %self.peer_fp, error = ?result,
                "could not store the time at which a computer went away");
        }
    }
}
