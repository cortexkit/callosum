use super::*;
use subc_protocol::{
    scope::{
        FederatedAttributes, FederatedPeerClass, ScopeAttributes, ScopeCarrier, ScopeEnd,
        ScopeKind, ScopeParent, ScopeRecord, ScopeRecordOutcome, ScopeRecordResult, ScopeSelector,
    },
    Principal,
};

pub(crate) struct FederatedScopes {
    handle: subc_client_rs::ModuleHandle,
    store: Arc<FedStore>,
    roster: Arc<RosterAuthority>,
    owner: Principal,
    providers: Arc<StdRwLock<HashMap<String, Option<Principal>>>>,
    state: Mutex<ScopeState>,
    dispatch: Weak<ConsumerDispatchShared>,
}

#[derive(Default)]
struct ScopeState {
    bases: HashMap<PublicKey, BaseScope>,
    names: HashMap<PublicKey, String>,
    renames: HashMap<PublicKey, RenamePause>,
    failures: HashMap<PublicKey, String>,
    claims: HashMap<(PublicKey, String), ClaimScope>,
    claim_creations: VecDeque<(tokio::time::Instant, PublicKey)>,
    routes: Vec<ClaimRoute>,
}

impl ScopeState {
    fn active_calls(&self, peer: PublicKey, module: &str, surface: CallSurfaceKind) -> usize {
        self.routes
            .iter()
            .filter(|route| {
                route.peer == peer
                    && route.module == module
                    && route.surface == surface
                    && !route.watch
            })
            .map(|route| route.activity.pins.load(Ordering::SeqCst))
            .sum()
    }
    fn needs_claim_creation(
        &mut self,
        key: &(PublicKey, String),
        now: tokio::time::Instant,
    ) -> Result<bool, ()> {
        if self.claims.contains_key(key) {
            return Ok(false);
        }
        self.claim_creations.retain(|(created, _)| {
            now.saturating_duration_since(*created) < Duration::from_secs(3600)
        });
        if self.claim_creations.len() >= 600
            || self
                .claim_creations
                .iter()
                .filter(|(_, peer)| *peer == key.0)
                .count()
                >= 60
        {
            return Err(());
        }
        Ok(true)
    }
    fn claim_victim(
        &self,
        peer: PublicKey,
        max_claims: usize,
    ) -> Result<Option<(PublicKey, String)>, ()> {
        let peer_full = self.claims.keys().filter(|(p, _)| *p == peer).count() >= max_claims;
        if !peer_full && self.bases.len() + self.claims.len() < 2048 {
            return Ok(None);
        }
        self.claims
            .iter()
            .filter(|((p, _), scope)| {
                (!peer_full || *p == peer)
                    && scope.activity.pins.load(Ordering::SeqCst) == 0
                    && !self.routes.iter().any(|route| {
                        route.selector.scope_ref == scope.record.scope_ref
                            && route.closed_at.is_some()
                    })
            })
            .min_by_key(|(_, scope)| scope.activity.last_used())
            .map(|(key, _)| Some(key.clone()))
            .ok_or(())
    }

    fn route_victim(&self, peer: PublicKey) -> Result<Option<usize>, ()> {
        let peer_full = self
            .routes
            .iter()
            .filter(|route| route.peer == peer)
            .count()
            >= 256;
        if !peer_full && self.routes.len() < 4096 {
            return Ok(None);
        }
        self.routes
            .iter()
            .enumerate()
            .filter(|(_, route)| {
                (!peer_full || route.peer == peer)
                    && route.closed_at.is_none()
                    && route.activity.pins.load(Ordering::SeqCst) == 0
            })
            .min_by_key(|(_, route)| route.activity.last_used())
            .map(|(index, _)| Some(index))
            .ok_or(())
    }

    fn refuse_peer(&mut self, peer: PublicKey, reason: String) {
        if self.failures.get(&peer) != Some(&reason) {
            tracing::warn!(target: "runtime", peer = %peer.fingerprint(), %reason,
                "federated base scope unavailable for peer");
            self.failures.insert(peer, reason);
        }
    }
}

fn safe_peer_name(name: Option<&String>, peer: PublicKey) -> String {
    name.map(|name| {
        fed_core::pairing::display_safe(name)
            .chars()
            .take(80)
            .collect::<String>()
    })
    .filter(|name| !name.is_empty())
    .unwrap_or_else(|| peer.fingerprint())
}

fn peer_attributes_valid(
    state: &mut ScopeState,
    peer: PublicKey,
    attributes: &FederatedAttributes,
) -> bool {
    if let Err(error) = attributes.validate() {
        state.refuse_peer(peer, format!("invalid attributes: {error}"));
        false
    } else {
        true
    }
}

#[derive(Clone)]
struct BaseScope {
    record: ScopeRecord,
    /// The peer's `effective_verified()` when this epoch was applied; a
    /// change re-epochs the scope.
    trusted: bool,
}

struct ClaimScope {
    record: ScopeRecord,
    activity: Arc<ClaimActivity>,
}

struct ClaimRoute {
    peer: PublicKey,
    module: String,
    surface: CallSurfaceKind,
    watch: bool,
    selector: ScopeSelector,
    identity: subc_protocol::BindIdentity,
    activity: Arc<ClaimActivity>,
    closed_at: Option<tokio::time::Instant>,
}

struct ClaimActivity {
    pins: std::sync::atomic::AtomicUsize,
    used: StdMutex<tokio::time::Instant>,
}

impl ClaimActivity {
    fn new(now: tokio::time::Instant) -> Arc<Self> {
        Arc::new(Self {
            pins: Default::default(),
            used: StdMutex::new(now),
        })
    }

    fn last_used(&self) -> tokio::time::Instant {
        *self.used.lock().unwrap_or_else(|p| p.into_inner())
    }
}

struct ClaimLease(Vec<Arc<ClaimActivity>>);

impl Drop for ClaimLease {
    fn drop(&mut self) {
        for activity in &self.0 {
            if activity.pins.fetch_sub(1, Ordering::SeqCst) == 1 {
                *activity.used.lock().unwrap_or_else(|p| p.into_inner()) =
                    tokio::time::Instant::now();
            }
        }
    }
}

struct ScopePeer {
    key: PublicKey,
    attributes: FederatedAttributes,
    /// The peer's `effective_verified()` from the roster snapshot.
    trusted: bool,
    admission: Option<Arc<PeerAdmission>>,
}

/// Pauses new dispatch at the same lock that marks an inbound call running.
/// Existing mutations finish with their old name before a rename retires routes.
struct RenamePause(Arc<PeerAdmission>);

impl RenamePause {
    fn start(admission: Arc<PeerAdmission>) -> Self {
        admission.lock_state().scope_rename_pending = true;
        Self(admission)
    }

    fn quiescent(&self) -> bool {
        self.0.lock_state().inbound_dispatches == 0
    }
}

impl Drop for RenamePause {
    fn drop(&mut self) {
        self.0.lock_state().scope_rename_pending = false;
        self.0.changed.notify_waiters();
    }
}

impl PeerAdmission {
    pub(crate) fn begin_scope_dispatch(self: &Arc<Self>) -> Option<InboundDispatchGuard> {
        let mut state = self.lock_state();
        if state.scope_rename_pending {
            return None;
        }
        state.inbound_dispatches = state.inbound_dispatches.checked_add(1)?;
        Some(InboundDispatchGuard {
            authority: Arc::downgrade(self),
        })
    }
}

fn base_record(attributes: FederatedAttributes, epoch: u64) -> ScopeRecord {
    ScopeRecord::new(
        format!(
            "fed-base:{}:{}",
            attributes.peer_fingerprint, attributes.pairing_id
        ),
        epoch,
        ScopeKind::Federated,
    )
    .with_attributes(ScopeAttributes::new().with_federated(Some(attributes)))
}

fn check_results(results: &[ScopeRecordResult], count: usize) -> Result<(), String> {
    if results.len() != count {
        return Err("scope reply did not account for every federated record".into());
    }
    Ok(())
}

fn isolate_refused_records(
    state: &mut ScopeState,
    bases: &mut HashMap<PublicKey, BaseScope>,
    upsert: &[ScopeRecord],
    results: &[ScopeRecordResult],
) -> Result<Vec<ScopeEnd>, String> {
    check_results(results, upsert.len())?;
    let mut end = Vec::new();
    for (record, result) in upsert.iter().zip(results) {
        if result.scope_ref != record.scope_ref || result.scope_epoch != record.scope_epoch {
            return Err("scope reply did not match the federated record".into());
        }
        let key = bases
            .iter()
            .find_map(|(key, base)| (base.record.scope_ref == record.scope_ref).then_some(*key))
            .ok_or("federated scope reply had no peer")?;
        if result.outcome == ScopeRecordOutcome::Refused {
            bases.remove(&key);
            state.refuse_peer(
                key,
                format!(
                    "daemon refused scope: {:?}: {:?}",
                    result.code, result.message
                ),
            );
            // A refused replacement leaves the old epoch live. End it as well
            // as the attempted epoch before allowing any more dispatches.
            end.push(ScopeEnd::new(&record.scope_ref, record.scope_epoch));
            if let Some(previous) = state
                .bases
                .get(&key)
                .filter(|base| base.record.scope_epoch != record.scope_epoch)
            {
                end.push(ScopeEnd::new(
                    &previous.record.scope_ref,
                    previous.record.scope_epoch,
                ));
            }
        } else {
            state.failures.remove(&key);
        }
    }
    Ok(end)
}

impl RendezvousRuntime {
    /// Discover support before registering any scope, preserving old daemons'
    /// unscoped binds and the existing callosum-self routes.
    pub async fn initialize_federated_scopes(
        &self,
        handle: subc_client_rs::ModuleHandle,
    ) -> Result<(), String> {
        if !self
            .shared
            .catalog
            .supports_federated_scopes()
            .await
            .map_err(|error| error.to_string())?
        {
            return Ok(());
        }
        let scopes = Arc::new(FederatedScopes {
            handle,
            store: Arc::clone(&self.shared.store),
            roster: Arc::clone(&self.shared.roster),
            owner: Principal::Reserved {
                module_id: self.shared.own_module_id.clone(),
            },
            providers: Arc::clone(&self.shared.catalog.federated_providers),
            dispatch: Arc::downgrade(&self.shared.dispatch),
            state: Mutex::new(ScopeState {
                names: self
                    .shared
                    .profile
                    .peers
                    .iter()
                    .map(|peer| (peer.public_key, peer.name.clone()))
                    .collect(),
                ..Default::default()
            }),
        });
        scopes.reconcile(self, None, true).await?;
        self.shared
            .dispatch
            .federated_scopes
            .set(scopes)
            .map_err(|_| "federated scopes already initialized".to_string())
    }

    pub(super) async fn refresh_federated_scopes(
        &self,
        profile: Option<&Profile>,
    ) -> Result<(), String> {
        let Some(scopes) = self.shared.dispatch.federated_scopes.get() else {
            return Ok(());
        };
        let result = scopes.reconcile(self, profile, false).await;
        if let Err(error) = &result {
            // Keeping a stale epoch after an authority change would preserve
            // routes that should have closed. A fresh process will sync in full.
            tracing::error!(target: "runtime", "federated scope reconciliation failed; stopping: {error}");
            self.shared.shutdown.cancel();
        }
        result
    }
}

impl FederatedScopes {
    async fn fit_base_budget(
        &self,
        state: &mut ScopeState,
        bases: &mut HashMap<PublicKey, BaseScope>,
    ) -> Result<(), String> {
        let mut attempted = HashSet::new();
        loop {
            let retained = |peer: &PublicKey| {
                state
                    .bases
                    .get(peer)
                    .zip(bases.get(peer))
                    .is_some_and(|(old, new)| {
                        old.record.scope_ref == new.record.scope_ref
                            && old.record.scope_epoch == new.record.scope_epoch
                    })
            };
            let claims = state
                .claims
                .keys()
                .filter(|(peer, _)| retained(peer))
                .count();
            if bases.len() + claims <= 2048 {
                return Ok(());
            }
            let victim = state
                .claims
                .iter()
                .filter(|((peer, _), scope)| {
                    retained(peer)
                        && scope.activity.pins.load(Ordering::SeqCst) == 0
                        && !attempted.contains(&(*peer, scope.record.scope_ref.clone()))
                        && !state.routes.iter().any(|route| {
                            route.selector.scope_ref == scope.record.scope_ref
                                && route.closed_at.is_some()
                        })
                })
                .min_by_key(|(_, scope)| scope.activity.last_used())
                .map(|(key, scope)| (key.clone(), scope.record.scope_ref.clone()));
            if let Some((key, reference)) = victim {
                attempted.insert((key.0, reference));
                // A route still draining keeps its scope budget until a later poll.
                let _ = self.end_claim(state, &key).await;
                continue;
            }
            let peer = bases
                .keys()
                .filter(|peer| !state.bases.contains_key(peer))
                .min_by_key(|peer| peer.fingerprint())
                .copied()
                .ok_or("existing federated scopes exceed the stack budget")?;
            bases.remove(&peer);
            state.refuse_peer(peer, "federated scope stack budget is full".into());
        }
    }
    pub(crate) async fn note_route_rebound(
        &self,
        module: &str,
        surface: CallSurfaceKind,
        identity: &subc_protocol::BindIdentity,
        selector: &ScopeSelector,
    ) {
        let mut state = self.state.lock().await;
        for route in &mut state.routes {
            if route.module == module
                && route.surface == surface
                && route.selector == *selector
                && route.identity.harness == identity.harness
                && route.identity.session == identity.session
                && route.identity.build_class != identity.build_class
                && route.closed_at.is_none()
            {
                route.closed_at = Some(tokio::time::Instant::now());
            }
        }
    }
    pub(crate) async fn note_route_closed(
        &self,
        peer: PublicKey,
        module: &str,
        identity: &subc_protocol::BindIdentity,
        selector: &ScopeSelector,
    ) {
        let mut state = self.state.lock().await;
        for route in &mut state.routes {
            if route.peer == peer
                && route.module == module
                && route.selector == *selector
                && route.identity.harness == identity.harness
                && route.identity.session == identity.session
                && route.closed_at.is_none()
            {
                route.closed_at = Some(tokio::time::Instant::now());
            }
        }
    }
    pub(crate) fn declares_claims(&self, module: &str) -> bool {
        self.providers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(module)
    }

    async fn end_claim(
        &self,
        state: &mut ScopeState,
        key: &(PublicKey, String),
    ) -> Result<(), String> {
        let scope = state
            .claims
            .get(key)
            .ok_or("claim eviction lost its scope")?;
        let reference = scope.record.scope_ref.clone();
        let epoch = scope.record.scope_epoch;
        self.close_matching_routes(state, |route| route.selector.scope_ref == reference)
            .await?;
        if state
            .routes
            .iter()
            .any(|route| route.selector.scope_ref == reference)
        {
            return Err("claim routes are still draining".into());
        }
        let reply = self
            .handle
            .scope_apply(
                self.generation().await?,
                vec![],
                vec![ScopeEnd::new(&reference, epoch)],
            )
            .await
            .map_err(|error| error.to_string())?;
        if reply.end_results.len() != 1 {
            return Err("claim eviction end was not acknowledged".into());
        }
        state.claims.remove(key);
        Ok(())
    }

    async fn close_matching_routes(
        &self,
        state: &mut ScopeState,
        matches: impl Fn(&ClaimRoute) -> bool,
    ) -> Result<(), String> {
        for route in &mut state.routes {
            if matches(route) && route.closed_at.is_none() {
                if route.activity.pins.load(Ordering::SeqCst) != 0 {
                    return Err("route is still in use".into());
                }
                let dispatch = self.dispatch.upgrade().ok_or("local dispatch is gone")?;
                dispatch
                    .close_federated_route(
                        &route.module,
                        route.surface,
                        &route.identity,
                        &route.selector,
                    )
                    .await;
                route.closed_at = Some(tokio::time::Instant::now());
            }
        }
        state
            .routes
            .retain(|route| !route.closed_at.is_some_and(release_after_close));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_claim(
        &self,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        identity: subc_protocol::BindIdentity,
        claim: Option<&serde_json::Value>,
        max_claims: usize,
        module_window: usize,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        self.prepare_route(
            peer,
            module,
            surface,
            identity,
            claim,
            max_claims,
            module_window,
            false,
        )
        .await
    }

    pub(crate) async fn prepare_watch(
        &self,
        peer: PublicKey,
        module: &str,
        identity: subc_protocol::BindIdentity,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        self.prepare_route(
            peer,
            module,
            CallSurfaceKind::Management,
            identity,
            None,
            64,
            usize::MAX,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_route(
        &self,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        identity: subc_protocol::BindIdentity,
        claim: Option<&serde_json::Value>,
        max_claims: usize,
        module_window: usize,
        watch: bool,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        let claim = claim
            .map(crate::claims::Claim::parse)
            .transpose()
            .map_err(|_| "fed_bad_call")?;
        let declares = self.declares_claims(module);
        if claim.as_ref().is_some_and(|claim| claim.requires_support()) && !declares {
            return Err("fed_claim_unsupported");
        }
        if !declares {
            // Agent and worker claims use the legacy route when the provider
            // does not declare scope-federated/v1; there is no claim to place.
            return Ok(crate::forwarder::PreparedDispatch::default());
        }
        let selector = self
            .selector_for_provider(peer, module)
            .await
            .map_err(|_| "fed_busy")?
            .ok_or("fed_busy")?;
        let mut state = self.state.lock().await;
        let now = tokio::time::Instant::now();
        if state.bases.get(&peer).is_none_or(|base| {
            !base.trusted
                || base.record.scope_ref != selector.scope_ref
                || Some(base.record.scope_epoch) != selector.scope_epoch
        }) {
            return Err("fed_busy");
        }
        self.close_matching_routes(&mut state, |route| {
            route.activity.pins.load(Ordering::SeqCst) == 0
                && now.saturating_duration_since(route.activity.last_used())
                    >= Duration::from_secs(60)
        })
        .await
        .map_err(|_| "fed_busy")?;
        let active = state.active_calls(peer, module, surface);
        if !watch && active >= module_window {
            return Err("fed_busy");
        }
        let mut pins = Vec::new();
        let selector = if let Some(claim) = claim.filter(|_| declares) {
            let key = (
                peer,
                crate::claims::identity(&Some(claim.wire()))
                    .expect("claim identity")
                    .to_string(),
            );
            if state
                .needs_claim_creation(&key, now)
                .map_err(|_| "fed_busy")?
            {
                if let Some(victim) = state
                    .claim_victim(peer, max_claims)
                    .map_err(|_| "fed_busy")?
                {
                    self.end_claim(&mut state, &victim)
                        .await
                        .map_err(|_| "fed_busy")?;
                }
                if max_claims == 0 || state.bases.len() + state.claims.len() >= 2048 {
                    return Err("fed_busy");
                }
                let base = state.bases.get(&peer).ok_or("fed_busy")?;
                if base.record.scope_ref != selector.scope_ref
                    || Some(base.record.scope_epoch) != selector.scope_epoch
                {
                    return Err("fed_busy");
                }
                let attributes = base
                    .record
                    .attributes
                    .federated
                    .clone()
                    .expect("base facts")
                    .with_remote_claim(Some(claim.remote_claim()));
                let record = ScopeRecord::new(
                    format!("fed-claim:{}", uuid::Uuid::new_v4()),
                    1,
                    ScopeKind::Federated,
                )
                .with_parent(Some(ScopeParent::new(
                    self.owner.clone(),
                    &base.record.scope_ref,
                    base.record.scope_epoch,
                )))
                .with_attributes(ScopeAttributes::new().with_federated(Some(attributes)));
                let reply = self
                    .handle
                    .scope_apply(
                        self.generation().await.map_err(|_| "fed_busy")?,
                        vec![record.clone()],
                        vec![],
                    )
                    .await
                    .map_err(|_| "fed_busy")?;
                if reply.results.len() != 1
                    || reply.results[0].outcome == ScopeRecordOutcome::Refused
                {
                    return Err("fed_busy");
                }
                state.claims.insert(
                    key.clone(),
                    ClaimScope {
                        record,
                        activity: ClaimActivity::new(now),
                    },
                );
                state.claim_creations.push_back((now, peer));
            }
            let principal = self
                .providers
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(module)
                .cloned()
                .flatten()
                .ok_or("fed_busy")?;
            let scope = state
                .claims
                .get_mut(&key)
                .expect("claim retained under state lock");
            if !scope
                .record
                .carriers
                .iter()
                .any(|carrier| carrier.principal == principal)
            {
                let mut record = scope.record.clone();
                record.carriers.push(
                    ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])),
                );
                let reply = self
                    .handle
                    .scope_apply(
                        self.generation().await.map_err(|_| "fed_busy")?,
                        vec![record.clone()],
                        vec![],
                    )
                    .await
                    .map_err(|_| "fed_busy")?;
                if reply.results.len() != 1
                    || reply.results[0].outcome == ScopeRecordOutcome::Refused
                {
                    return Err("fed_busy");
                }
                scope.record = record;
            }
            *scope
                .activity
                .used
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = now;
            pins.push(Arc::clone(&scope.activity));
            ScopeSelector::new(
                self.owner.clone(),
                &scope.record.scope_ref,
                Some(scope.record.scope_epoch),
            )
        } else {
            selector
        };
        let existing = state.routes.iter().position(|route| {
            route.peer == peer
                && route.module == module
                && route.closed_at.is_none()
                && route.surface == surface
                && route.watch == watch
                && route.selector == selector
                && route.identity.harness == identity.harness
                && route.identity.session == identity.session
                && route.identity.build_class == identity.build_class
        });
        let index = if let Some(index) = existing {
            index
        } else {
            if let Some(victim) = state.route_victim(peer).map_err(|_| "fed_busy")? {
                let route = &state.routes[victim];
                let victim = (
                    route.peer,
                    route.selector.clone(),
                    route.module.clone(),
                    route.surface,
                    route.identity.clone(),
                    route.watch,
                );
                self.close_matching_routes(&mut state, |route| {
                    route.peer == victim.0
                        && route.selector == victim.1
                        && route.module == victim.2
                        && route.surface == victim.3
                        && route.identity.harness == victim.4.harness
                        && route.identity.session == victim.4.session
                        && route.identity.build_class == victim.4.build_class
                        && route.watch == victim.5
                })
                .await
                .map_err(|_| "fed_busy")?;
                if state.routes.len() >= 4096
                    || state
                        .routes
                        .iter()
                        .filter(|route| route.peer == peer)
                        .count()
                        >= 256
                {
                    return Err("fed_busy");
                }
            }
            state.routes.push(ClaimRoute {
                peer,
                module: module.into(),
                surface,
                watch,
                selector: selector.clone(),
                identity,
                activity: ClaimActivity::new(now),
                closed_at: None,
            });
            state.routes.len() - 1
        };
        *state.routes[index]
            .activity
            .used
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = now;
        pins.push(Arc::clone(&state.routes[index].activity));
        for activity in &pins {
            activity.pins.fetch_add(1, Ordering::SeqCst);
        }
        Ok(crate::forwarder::PreparedDispatch {
            selector: Some(selector),
            _lease: Some(Arc::new(ClaimLease(pins))),
            ..Default::default()
        })
    }

    async fn generation(&self) -> Result<u64, String> {
        let store = Arc::clone(&self.store);
        crate::blocking::run_blocking("federated scope generation", move || {
            store.next_catalog_generation()
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
    }

    async fn reconcile(
        &self,
        runtime: &RendezvousRuntime,
        profile: Option<&Profile>,
        full: bool,
    ) -> Result<(), String> {
        let mut state = self.state.lock().await;
        self.close_matching_routes(&mut state, |route| {
            route.activity.pins.load(Ordering::SeqCst) == 0
                && route.activity.last_used().elapsed() >= Duration::from_secs(60)
        })
        .await?;
        if let Some(profile) = profile {
            state.names = profile
                .peers
                .iter()
                .map(|peer| (peer.public_key, peer.name.clone()))
                .collect();
        }
        let names = state.names.clone();
        let reader = runtime.clone();
        let peers = crate::blocking::run_blocking("federated scope roster", move || {
            let known: HashSet<_> = reader
                .shared
                .store
                .federated_scope_known_peers()?
                .into_iter()
                .collect();
            let admissions: HashMap<_, _> = reader
                .peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .map(|(key, peer)| (*key, Arc::clone(&peer.admission)))
                .collect();
            let registry_names: HashMap<_, _> = reader
                .registry_rows
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .map(|(key, row)| (*key, row.name.clone()))
                .collect();
            let mut peers = Vec::new();
            for peer in reader.shared.store.paired_devices_snapshot()? {
                if peer.key == reader.shared.keypair.public()
                    || peer.tombstoned
                    || reader.router.transiently_tombstoned(peer.key)
                    || matches!(
                        peer.entry.provenance,
                        Provenance::OrgGrant(OrgMembership::Tombstoned)
                    )
                    || (peer.ceremony_counter == 0
                        && !peer.entry.effective_verified()
                        && !known.contains(&peer.key))
                {
                    continue;
                }
                let peer_name = safe_peer_name(
                    names
                        .get(&peer.key)
                        .or_else(|| registry_names.get(&peer.key)),
                    peer.key,
                );
                let class = federated_class(peer.entry.device_class);
                peers.push(ScopePeer {
                    key: peer.key,
                    attributes: FederatedAttributes::new(
                        class,
                        peer.key.fingerprint(),
                        format!(
                            "{}:{}",
                            reader.shared.store.incarnation(),
                            peer.ceremony_counter
                        ),
                        peer_name,
                    ),
                    trusted: peer.entry.effective_verified(),
                    admission: admissions.get(&peer.key).cloned(),
                });
            }
            Ok::<_, StoreError>(peers)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        let mut bases = HashMap::new();
        let mut waiting = HashSet::new();
        let present: HashSet<_> = peers.iter().map(|peer| peer.key).collect();
        state.failures.retain(|key, _| present.contains(key));
        for mut peer in peers {
            if !peer_attributes_valid(&mut state, peer.key, &peer.attributes) {
                continue;
            }
            let old_name = state
                .bases
                .get(&peer.key)
                .and_then(|base| base.record.attributes.federated.as_ref())
                .map(|facts| facts.peer_name.clone());
            if let (Some(old_name), Some(admission)) = (old_name, peer.admission) {
                if old_name != peer.attributes.peer_name {
                    let first_pause = !state.renames.contains_key(&peer.key);
                    let pause = state
                        .renames
                        .entry(peer.key)
                        .or_insert_with(|| RenamePause::start(admission));
                    if !pause.quiescent() {
                        if first_pause {
                            tracing::info!(target: "runtime", peer = %peer.key.fingerprint(),
                                old_name = %old_name, new_name = %peer.attributes.peer_name,
                                "deferring federated scope rename until admitted calls drain");
                        }
                        // The roster poll retries this peer after its admitted
                        // work drains. Other peers' revocations must not wait.
                        waiting.insert(peer.key);
                        peer.attributes.peer_name = old_name;
                    }
                }
            }
            if let Some(previous) = state.bases.get(&peer.key) {
                let old = previous
                    .record
                    .attributes
                    .federated
                    .as_ref()
                    .expect("base attributes");
                if old == &peer.attributes && previous.trusted == peer.trusted {
                    bases.insert(peer.key, previous.clone());
                    continue;
                }
            }
            let store = Arc::clone(&self.store);
            let facts = serde_json::to_string(&(&peer.attributes, peer.trusted))
                .map_err(|error| error.to_string())?;
            let key = peer.key;
            let epoch = crate::blocking::run_blocking("federated scope epoch", move || {
                store.federated_scope_epoch(key, &facts)
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
            let mut record = base_record(peer.attributes, epoch);
            if let Some(previous) = state
                .bases
                .get(&key)
                .filter(|old| old.record.scope_ref == record.scope_ref)
            {
                record.carriers = previous.record.carriers.clone();
            }
            bases.insert(
                key,
                BaseScope {
                    record,
                    trusted: peer.trusted,
                },
            );
        }
        self.fit_base_budget(&mut state, &mut bases).await?;
        let upsert: Vec<_> = bases
            .iter()
            .filter(|(key, base)| {
                full || state
                    .bases
                    .get(key)
                    .is_none_or(|previous| previous.record != base.record)
            })
            .map(|(_, base)| base.record.clone())
            .collect();
        let mut end: Vec<_> = state
            .bases
            .iter()
            .filter(|(key, base)| {
                bases
                    .get(key)
                    .is_none_or(|next| next.record.scope_ref != base.record.scope_ref)
            })
            .map(|(_, base)| ScopeEnd::new(&base.record.scope_ref, base.record.scope_epoch))
            .collect();
        let mut retired: HashSet<_> = state
            .bases
            .iter()
            .filter_map(|(peer, base)| {
                bases
                    .get(peer)
                    .is_none_or(|next| {
                        next.record.scope_ref != base.record.scope_ref
                            || next.record.scope_epoch != base.record.scope_epoch
                    })
                    .then_some(*peer)
            })
            .collect();
        end.extend(
            state
                .claims
                .iter()
                .filter(|((peer, _), _)| retired.contains(peer))
                .map(|(_, scope)| ScopeEnd::new(&scope.record.scope_ref, scope.record.scope_epoch)),
        );
        let results = if full {
            let reply = self
                .handle
                .scope_sync(self.generation().await?, upsert.clone())
                .await
                .map_err(|error| error.to_string())?;
            reply.results
        } else if !upsert.is_empty() || !end.is_empty() {
            let reply = self
                .handle
                .scope_apply(self.generation().await?, upsert.clone(), end.clone())
                .await
                .map_err(|error| error.to_string())?;
            if reply.end_results.len() != end.len() {
                return Err("scope reply did not account for every federated end".into());
            }
            reply.results
        } else {
            vec![]
        };
        let mut refused_ends = isolate_refused_records(&mut state, &mut bases, &upsert, &results)?;
        if !refused_ends.is_empty() {
            let refused: HashSet<_> = state
                .bases
                .iter()
                .filter(|(_, base)| {
                    refused_ends
                        .iter()
                        .any(|end| end.scope_ref == base.record.scope_ref)
                })
                .map(|(peer, _)| *peer)
                .collect();
            refused_ends.extend(
                state
                    .claims
                    .iter()
                    .filter(|((peer, _), _)| refused.contains(peer))
                    .map(|(_, scope)| {
                        ScopeEnd::new(&scope.record.scope_ref, scope.record.scope_epoch)
                    }),
            );
            retired.extend(refused);
            let reply = self
                .handle
                .scope_apply(self.generation().await?, vec![], refused_ends.clone())
                .await
                .map_err(|error| error.to_string())?;
            check_results(&reply.results, 0)?;
            if reply.end_results.len() != refused_ends.len() {
                return Err("scope reply did not account for every refused-peer end".into());
            }
        }
        for record in upsert.iter().filter(|record| {
            bases
                .values()
                .any(|base| base.record.scope_ref == record.scope_ref)
        }) {
            let facts = record
                .attributes
                .federated
                .as_ref()
                .expect("base attributes");
            tracing::info!(target: "runtime", peer = %facts.peer_fingerprint,
                scope_ref = %record.scope_ref, epoch = record.scope_epoch,
                peer_class = ?facts.peer_class, peer_name = %facts.peer_name,
                "applied federated base scope");
        }
        waiting.retain(|key| bases.contains_key(key));
        state.claims.retain(|(peer, _), _| !retired.contains(peer));
        for route in &mut state.routes {
            if retired.contains(&route.peer) && route.closed_at.is_none() {
                route.closed_at = Some(tokio::time::Instant::now());
            }
        }
        state.bases = bases;
        state.renames.retain(|key, _| waiting.contains(key));
        Ok(())
    }

    /// Give the provider permission to open onward scoped routes only to Cingulate
    /// before dispatch. The daemon adds this authority without closing existing routes.
    pub(crate) async fn selector_for_provider(
        &self,
        peer: PublicKey,
        module: &str,
    ) -> Result<Option<ScopeSelector>, String> {
        let principal = self
            .providers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(module)
            .cloned();
        let principal = match principal {
            Some(Some(principal)) => Some(principal),
            Some(None) => return Err("federated provider has no daemon-verified principal".into()),
            None => None,
        };
        let store = Arc::clone(&self.store);
        let durable = crate::blocking::run_blocking("federated dispatch pairing", move || {
            store.paired_device_snapshot(peer)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?
        .ok_or("peer pairing was removed before federated dispatch")?;
        let mut state = self.state.lock().await;
        let base = state
            .bases
            .get(&peer)
            .cloned()
            .ok_or("paired peer has no federated base scope")?;
        let current = self
            .roster
            .entry(peer)
            .ok_or("peer has no current roster entry")?;
        let facts = base
            .record
            .attributes
            .federated
            .as_ref()
            .expect("base attributes");
        if !base.trusted
            || !current.effective_verified()
            || !durable.entry.effective_verified()
            || durable.tombstoned
        {
            return Err("peer verification is unavailable for federated dispatch".into());
        }
        if facts.peer_class != federated_class(current.device_class)
            || facts.peer_class != federated_class(durable.entry.device_class)
            || facts.pairing_id
                != format!("{}:{}", self.store.incarnation(), durable.ceremony_counter)
        {
            return Err("peer pairing is awaiting federated scope reconciliation".into());
        }
        if let Some(principal) = principal.filter(|principal| {
            !base
                .record
                .carriers
                .iter()
                .any(|carrier| &carrier.principal == principal)
        }) {
            let mut record = base.record.clone();
            record
                .carriers
                .push(ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])));
            let reply = self
                .handle
                .scope_apply(self.generation().await?, vec![record.clone()], vec![])
                .await
                .map_err(|error| error.to_string())?;
            check_results(&reply.results, 1)?;
            if reply.results[0].outcome == ScopeRecordOutcome::Refused {
                let reason = format!(
                    "daemon refused carrier: {:?}: {:?}",
                    reply.results[0].code, reply.results[0].message
                );
                state.bases.remove(&peer);
                state.refuse_peer(peer, reason.clone());
                let mut end = vec![ScopeEnd::new(
                    &base.record.scope_ref,
                    base.record.scope_epoch,
                )];
                end.extend(
                    state
                        .claims
                        .iter()
                        .filter(|((key, _), _)| *key == peer)
                        .map(|(_, scope)| {
                            ScopeEnd::new(&scope.record.scope_ref, scope.record.scope_epoch)
                        }),
                );
                let ended = self
                    .handle
                    .scope_apply(self.generation().await?, vec![], end.clone())
                    .await
                    .map_err(|error| error.to_string())?;
                check_results(&ended.results, 0)?;
                if ended.end_results.len() != end.len() {
                    return Err("scope reply did not account for refused carrier end".into());
                }
                state.claims.retain(|(key, _), _| *key != peer);
                for route in &mut state.routes {
                    if route.peer == peer && route.closed_at.is_none() {
                        route.closed_at = Some(tokio::time::Instant::now());
                    }
                }
                return Err(reason);
            }
            state
                .bases
                .get_mut(&peer)
                .expect("base retained under state lock")
                .record = record;
        }
        Ok(Some(ScopeSelector::new(
            self.owner.clone(),
            &base.record.scope_ref,
            Some(base.record.scope_epoch),
        )))
    }
}

fn release_after_close(closed_at: tokio::time::Instant) -> bool {
    // This bound assumes GOODBYE was queued. subc-client-rs 0.38.0 can drop it
    // when the writer queue is full; 0.38.1's awaited send is required before
    // these credits can safely be reused in that case.
    // The daemon's LATE_MODULE_GOODBYE_DEADLINE (DEFAULT_DRAIN_TIMEOUT)
    // bounds delivery of GOODBYE to a provider with a full writer queue.
    const PROVIDER_ROUTE_CLOSE_GRACE: Duration = Duration::from_secs(30);
    closed_at.elapsed() >= PROVIDER_ROUTE_CLOSE_GRACE
}

fn federated_class(class: Option<DeviceClass>) -> FederatedPeerClass {
    match class {
        Some(DeviceClass::Computer) => FederatedPeerClass::Computer,
        Some(DeviceClass::Phone) => FederatedPeerClass::Phone,
        Some(DeviceClass::Sim) => FederatedPeerClass::Sim,
        None => FederatedPeerClass::Unknown,
    }
}

#[cfg(test)]
#[path = "federated_tests.rs"]
mod tests;
