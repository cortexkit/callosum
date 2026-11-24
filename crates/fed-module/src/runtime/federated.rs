use super::*;
use subc_protocol::{
    scope::{
        FederatedAttributes, FederatedPeerClass, ScopeAttributes, ScopeCarrier, ScopeEnd,
        ScopeKind, ScopeParent, ScopeRecord, ScopeRecordOutcome, ScopeRecordResult, ScopeSelector,
    },
    Principal,
};

// A route credit counts one daemon/provider routing channel. Keep that channel
// counted through LATE_MODULE_GOODBYE_DEADLINE (DEFAULT_DRAIN_TIMEOUT), which
// bounds delivery of the provider's GOODBYE to its writer queue.
const PROVIDER_ROUTE_CLOSE_GRACE: Duration = Duration::from_secs(30);

// Bounds one scope call to the daemon, including the wait for room in the SDK's
// writer queue. The SDK bounds only the reply wait (10 s). Some scope calls run
// while the shared scope state is locked, so an unbounded one would stall every
// peer's dispatch.
const SCOPE_CALL_DEADLINE: Duration = Duration::from_secs(15);

struct ScopeSyncAck {
    results: Vec<ScopeRecordResult>,
}

struct ScopeApplyAck {
    results: Vec<ScopeRecordResult>,
    end_results: Vec<subc_protocol::scope::ScopeEndResult>,
}

#[async_trait::async_trait]
trait FederatedScopeControl: Send + Sync {
    async fn scope_sync(
        &self,
        generation: u64,
        records: Vec<ScopeRecord>,
    ) -> Result<ScopeSyncAck, subc_client_rs::ScopeCallError>;
    async fn scope_apply(
        &self,
        generation: u64,
        records: Vec<ScopeRecord>,
        end: Vec<ScopeEnd>,
    ) -> Result<ScopeApplyAck, subc_client_rs::ScopeCallError>;
}

#[async_trait::async_trait]
impl FederatedScopeControl for subc_client_rs::ModuleHandle {
    async fn scope_sync(
        &self,
        generation: u64,
        records: Vec<ScopeRecord>,
    ) -> Result<ScopeSyncAck, subc_client_rs::ScopeCallError> {
        let reply = subc_client_rs::ModuleHandle::scope_sync(self, generation, records).await?;
        Ok(ScopeSyncAck {
            results: reply.results,
        })
    }

    async fn scope_apply(
        &self,
        generation: u64,
        records: Vec<ScopeRecord>,
        end: Vec<ScopeEnd>,
    ) -> Result<ScopeApplyAck, subc_client_rs::ScopeCallError> {
        let reply =
            subc_client_rs::ModuleHandle::scope_apply(self, generation, records, end).await?;
        Ok(ScopeApplyAck {
            results: reply.results,
            end_results: reply.end_results,
        })
    }
}

pub(crate) struct FederatedScopes {
    handle: Arc<dyn FederatedScopeControl>,
    store: Arc<FedStore>,
    roster: Arc<RosterAuthority>,
    owner: Principal,
    providers: Arc<StdRwLock<HashMap<String, Option<Principal>>>>,
    deferred_providers: Arc<StdRwLock<crate::subc::DeferredProviders>>,
    /// Locks only in-memory scope bookkeeping. Never hold it across a sleep or
    /// a close wait: every peer's federated dispatch takes it.
    state: Mutex<ScopeState>,
    /// Orders daemon scope calls. The daemon refuses a generation at or below
    /// the last one it accepted, so allocating a generation and sending the
    /// call it numbers must not interleave with another scope call. Taken
    /// after `state` when both are held, never before it.
    control: Mutex<()>,
    dispatch: Weak<ConsumerDispatchShared>,
    windows: Arc<ModuleWindows>,
    route_changed: Arc<tokio::sync::Notify>,
    catalog: tokio::sync::watch::Receiver<CatalogWatchValue>,
}

type ModuleWindowKey = (PublicKey, String, bool);

#[derive(Default)]
struct ModuleWindows {
    active: StdMutex<HashMap<ModuleWindowKey, usize>>,
    changed: tokio::sync::Notify,
}

impl ModuleWindows {
    async fn acquire(
        self: &Arc<Self>,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        limit: usize,
    ) -> ModuleWindowLease {
        let key = (
            peer,
            module.to_owned(),
            surface == CallSurfaceKind::Management,
        );
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut active = self.active.lock().unwrap_or_else(|p| p.into_inner());
                let used = active.entry(key.clone()).or_default();
                if *used < limit.max(1) {
                    *used += 1;
                    return ModuleWindowLease {
                        windows: Arc::clone(self),
                        key,
                    };
                }
            }
            changed.await;
        }
    }
}

pub(crate) struct ModuleWindowLease {
    windows: Arc<ModuleWindows>,
    key: ModuleWindowKey,
}

impl Drop for ModuleWindowLease {
    fn drop(&mut self) {
        let mut active = self
            .windows
            .active
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let used = active
            .get_mut(&self.key)
            .expect("a held module window is registered");
        *used -= 1;
        if *used == 0 {
            active.remove(&self.key);
        }
        drop(active);
        self.windows.changed.notify_waiters();
    }
}

#[derive(Default)]
struct ScopeState {
    bases: HashMap<PublicKey, BaseScope>,
    names: HashMap<PublicKey, String>,
    renames: HashMap<PublicKey, RenamePause>,
    failures: HashMap<PublicKey, String>,
    claims: HashMap<(PublicKey, String), ClaimScope>,
    uncertain_claims: HashMap<(PublicKey, String), ScopeRecord>,
    claim_creations: VecDeque<(tokio::time::Instant, PublicKey)>,
    routes: Vec<ClaimRoute>,
}

impl ScopeState {
    fn live_claim_count(&self) -> usize {
        self.claims.len() + self.uncertain_claims.len()
    }

    fn peer_claim_count(&self, peer: PublicKey) -> usize {
        self.claims
            .keys()
            .chain(self.uncertain_claims.keys())
            .filter(|(key, _)| *key == peer)
            .count()
    }
    #[cfg(test)]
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
        if self.uncertain_claims.contains_key(key) {
            return Err(());
        }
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
        let peer_full = self.peer_claim_count(peer) >= max_claims;
        if !peer_full && self.bases.len() + self.live_claim_count() < 2048 {
            return Ok(None);
        }
        self.claims
            .iter()
            .filter(|((p, _), scope)| {
                (!peer_full || *p == peer)
                    && scope.activity.pins.load(Ordering::SeqCst) == 0
                    && !scope.activity.is_ending()
                    && !self.routes.iter().any(|route| {
                        route.scope_ref() == Some(scope.record.scope_ref.as_str())
                            && !route.is_open()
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
                    && route.is_open()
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

    /// Whether `selector` still names the peer's trusted base scope, or one of
    /// its claims that no eviction is ending.
    fn selector_current(&self, peer: PublicKey, selector: &ScopeSelector) -> bool {
        let Some(base) = self.bases.get(&peer) else {
            return false;
        };
        base.trusted
            && ((base.record.scope_ref == selector.scope_ref
                && Some(base.record.scope_epoch) == selector.scope_epoch)
                || self.claims.iter().any(|((key, _), claim)| {
                    *key == peer
                        && !claim.activity.is_ending()
                        && claim.record.scope_ref == selector.scope_ref
                        && Some(claim.record.scope_epoch) == selector.scope_epoch
                }))
    }

    /// What still holds a scope's routes: closes that have not returned, and
    /// the end of the latest provider grace among closes that have. A close
    /// that failed has no close time and holds nothing here.
    fn scope_drain(&self, reference: &str) -> RouteWait {
        let mut wait = RouteWait::default();
        for route in self
            .routes
            .iter()
            .filter(|route| route.scope_ref() == Some(reference))
        {
            if let Some(task) = route.close_task.as_ref().filter(|task| !task.is_finished()) {
                wait.closes.push(Arc::clone(task));
            }
            if let Some(at) = route.close_time() {
                let release = at + PROVIDER_ROUTE_CLOSE_GRACE;
                wait.until = Some(wait.until.map_or(release, |until| until.max(release)));
            }
        }
        wait
    }
}

/// Route closes and a grace deadline that a caller waits for after it has
/// released the scope state. The caller rechecks everything under the lock
/// once the wait ends.
#[derive(Default)]
struct RouteWait {
    closes: Vec<Arc<crate::subc::RouteCloseTask>>,
    until: Option<tokio::time::Instant>,
}

impl RouteWait {
    fn is_empty(&self) -> bool {
        self.closes.is_empty() && self.until.is_none()
    }

    /// Returns when the listed closes have all returned, the deadline passes,
    /// or `changed` fires because some route changed.
    async fn wait(self, changed: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>) {
        tokio::select! {
            () = changed => {},
            () = async {
                match self.until {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending::<()>().await,
                }
            } => {},
            () = async {
                if self.closes.is_empty() {
                    std::future::pending::<()>().await;
                }
                for task in &self.closes {
                    task.wait().await;
                }
            } => {},
        }
    }
}

/// The outcome of trying to reserve route credit without waiting.
enum RouteReservation {
    Ready(Arc<ClaimActivity>),
    Wait(RouteWait),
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
    selector: Option<ScopeSelector>,
    identity: subc_protocol::BindIdentity,
    activity: Arc<ClaimActivity>,
    closed_at: Option<tokio::time::Instant>,
    close_task: Option<Arc<crate::subc::RouteCloseTask>>,
}

impl ClaimRoute {
    fn is_open(&self) -> bool {
        self.closed_at.is_none() && self.close_task.is_none()
    }

    fn close_time(&self) -> Option<tokio::time::Instant> {
        match &self.close_task {
            Some(task) => task
                .finished_at()
                .map(|at| self.closed_at.map_or(at, |closed| closed.max(at))),
            None => self.closed_at,
        }
    }
    fn scope_ref(&self) -> Option<&str> {
        self.selector
            .as_ref()
            .map(|selector| selector.scope_ref.as_str())
    }
}

struct ClaimActivity {
    pins: std::sync::atomic::AtomicUsize,
    used: StdMutex<tokio::time::Instant>,
    /// Set while an eviction drains this claim's routes and ends its scope.
    /// An ending claim keeps its budget slot but takes no new calls and is not
    /// picked as a victim again.
    ending: std::sync::atomic::AtomicBool,
}

impl ClaimActivity {
    fn new(now: tokio::time::Instant) -> Arc<Self> {
        Arc::new(Self {
            pins: Default::default(),
            used: StdMutex::new(now),
            ending: Default::default(),
        })
    }

    fn last_used(&self) -> tokio::time::Instant {
        *self.used.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn is_ending(&self) -> bool {
        self.ending.load(Ordering::SeqCst)
    }
}

struct ClaimLease(Vec<Arc<ClaimActivity>>, Arc<tokio::sync::Notify>);

/// A claim that an eviction marked ending. Dropping it, whether the eviction
/// finished, failed or its caller was cancelled, clears the mark and wakes
/// waiters: a claim still present after a failed eviction is usable again.
struct ClaimEviction {
    key: (PublicKey, String),
    reference: String,
    epoch: u64,
    activity: Arc<ClaimActivity>,
    changed: Arc<tokio::sync::Notify>,
}

impl Drop for ClaimEviction {
    fn drop(&mut self) {
        self.activity.ending.store(false, Ordering::SeqCst);
        self.changed.notify_waiters();
    }
}

pub(crate) struct FederatedRouteLease {
    activity: Arc<ClaimActivity>,
    _lease: ClaimLease,
}

impl Drop for ClaimLease {
    fn drop(&mut self) {
        for activity in &self.0 {
            if activity.pins.fetch_sub(1, Ordering::SeqCst) == 1 {
                *activity.used.lock().unwrap_or_else(|p| p.into_inner()) =
                    tokio::time::Instant::now();
            }
        }
        self.1.notify_waiters();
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

fn finish_federated_scope_initialization(
    result: Result<bool, String>,
    daemon_version: Option<&str>,
) -> Result<(), String> {
    match &result {
        Ok(false) => tracing::info!(target: "runtime",
            "federated scopes are unavailable: daemon {} does not advertise scope-federated/v1; on-behalf-v1 and deferred-v1 won't be offered",
            fed_core::pairing::display_safe(daemon_version.unwrap_or("unknown")),
        ),
        Err(error) => tracing::warn!(target: "runtime",
            "federated scope initialization failed: {error}"
        ),
        Ok(true) => {}
    }
    result.map(|_| ())
}

impl RendezvousRuntime {
    /// Discover support before registering any scope, preserving old daemons'
    /// unscoped binds and the existing callosum-self routes.
    pub async fn initialize_federated_scopes(
        &self,
        handle: subc_client_rs::ModuleHandle,
    ) -> Result<(), String> {
        let result = self.try_initialize_federated_scopes(handle).await;
        finish_federated_scope_initialization(
            result,
            self.shared.catalog.daemon_version().as_deref(),
        )
    }

    async fn try_initialize_federated_scopes(
        &self,
        handle: subc_client_rs::ModuleHandle,
    ) -> Result<bool, String> {
        if !self
            .shared
            .catalog
            .supports_federated_scopes()
            .await
            .map_err(|error| error.to_string())?
        {
            return Ok(false);
        }
        let scopes = Arc::new(FederatedScopes {
            handle: Arc::new(handle),
            store: Arc::clone(&self.shared.store),
            roster: Arc::clone(&self.shared.roster),
            owner: Principal::Reserved {
                module_id: self.shared.own_module_id.clone(),
            },
            providers: Arc::clone(&self.shared.catalog.federated_providers),
            deferred_providers: Arc::clone(&self.shared.catalog.deferred_providers),
            dispatch: Arc::downgrade(&self.shared.dispatch),
            windows: Arc::default(),
            route_changed: Arc::default(),
            catalog: self.shared.catalog_tx.subscribe(),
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
            control: Mutex::new(()),
        });
        scopes.reconcile(self, None, true).await?;
        self.shared
            .dispatch
            .federated_scopes
            .set(scopes)
            .map(|()| true)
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
    pub(crate) fn close_notifier(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.route_changed)
    }

    fn start_owned_route_close(
        &self,
        route: &mut ClaimRoute,
    ) -> Result<Arc<crate::subc::RouteCloseTask>, String> {
        let dispatch = self.dispatch.upgrade().ok_or("local dispatch is gone")?;
        let task = crate::subc::RouteCloseTask::new(Some(Arc::clone(&self.route_changed)));
        route.close_task = Some(Arc::clone(&task));
        dispatch.start_route_close(
            Arc::clone(&task),
            &route.module,
            route.surface,
            &route.identity,
            route.selector.as_ref(),
        );
        Ok(task)
    }

    /// Sends one `scope.apply` with a fresh generation, in generation order
    /// with every other scope call and bounded by `SCOPE_CALL_DEADLINE`. A
    /// deadline miss reads as `ScopeCallError::Timeout`: the daemon may still
    /// have applied the change.
    async fn apply_scopes(
        &self,
        upsert: Vec<ScopeRecord>,
        end: Vec<ScopeEnd>,
    ) -> Result<ScopeApplyAck, String> {
        let _order = self.control.lock().await;
        let generation = self.generation().await?;
        tokio::time::timeout(
            SCOPE_CALL_DEADLINE,
            self.handle.scope_apply(generation, upsert, end),
        )
        .await
        .unwrap_or(Err(subc_client_rs::ScopeCallError::Timeout))
        .map_err(|error| error.to_string())
    }

    /// `scope.sync` counterpart of `apply_scopes`.
    async fn sync_scopes(&self, records: Vec<ScopeRecord>) -> Result<ScopeSyncAck, String> {
        let _order = self.control.lock().await;
        let generation = self.generation().await?;
        tokio::time::timeout(
            SCOPE_CALL_DEADLINE,
            self.handle.scope_sync(generation, records),
        )
        .await
        .unwrap_or(Err(subc_client_rs::ScopeCallError::Timeout))
        .map_err(|error| error.to_string())
    }

    async fn cleanup_uncertain_claims(&self, state: &mut ScopeState) {
        if state.uncertain_claims.is_empty() {
            return;
        }
        let ends: Vec<_> = state
            .uncertain_claims
            .values()
            .map(|record| ScopeEnd::new(&record.scope_ref, record.scope_epoch))
            .collect();
        match self.apply_scopes(vec![], ends.clone()).await {
            Ok(reply)
                if reply.results.is_empty()
                    && reply.end_results.len() == ends.len()
                    && reply.end_results.iter().zip(&ends).all(|(result, end)| {
                        result.scope_ref == end.scope_ref && result.scope_epoch == end.scope_epoch
                    }) =>
            {
                state.uncertain_claims.clear();
            }
            Ok(_) => {
                tracing::warn!(target:"runtime","unconfirmed scope cleanup returned an incomplete acknowledgement")
            }
            Err(error) => {
                tracing::warn!(target:"runtime",%error,"unconfirmed scope cleanup will be retried")
            }
        }
    }
    pub(crate) async fn acquire_module_window(
        &self,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
    ) -> ModuleWindowLease {
        let limit = self
            .catalog
            .borrow()
            .as_ref()
            .and_then(|catalog| catalog.as_ref().ok())
            .and_then(|catalog| {
                catalog
                    .modules
                    .iter()
                    .find(|entry| entry.module_id == module)
            })
            .map(|entry| {
                if surface == CallSurfaceKind::Management {
                    entry.management_concurrency
                } else {
                    entry
                        .concurrency
                        .unwrap_or(fed_core::catalog::WireConcurrency::Serial)
                }
            })
            .map_or(1, |concurrency| match concurrency {
                fed_core::catalog::WireConcurrency::Serial => 1,
                fed_core::catalog::WireConcurrency::ModuleManaged => 32,
                fed_core::catalog::WireConcurrency::StatelessParallel => 1024,
            });
        self.windows.acquire(peer, module, surface, limit).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn bind_route(
        &self,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        identity: subc_protocol::BindIdentity,
        selector: Option<ScopeSelector>,
        watch: bool,
    ) -> Result<Arc<FederatedRouteLease>, String> {
        loop {
            let changed = self.route_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = {
                let mut state = self.state.lock().await;
                if let Some(selector) = &selector {
                    if !state.bases.contains_key(&peer) {
                        return Err("peer has no federated base scope".into());
                    }
                    if !state.selector_current(peer, selector) {
                        return Err("federated scope ended while the call waited".into());
                    }
                }
                self.close_matching_routes(&mut state, |route| {
                    route.activity.pins.load(Ordering::SeqCst) == 0
                        && route.activity.last_used().elapsed() >= Duration::from_secs(60)
                })?;
                match self.try_reserve_route(
                    &mut state,
                    peer,
                    module,
                    surface,
                    &identity,
                    selector.as_ref(),
                    watch,
                ) {
                    Ok(RouteReservation::Ready(activity)) => {
                        activity.pins.fetch_add(1, Ordering::SeqCst);
                        return Ok(Arc::new(FederatedRouteLease {
                            activity: Arc::clone(&activity),
                            _lease: ClaimLease(vec![activity], Arc::clone(&self.route_changed)),
                        }));
                    }
                    Ok(RouteReservation::Wait(wait)) => wait,
                    Err(_) => RouteWait {
                        closes: Vec::new(),
                        until: state
                            .routes
                            .iter()
                            .filter_map(|route| {
                                route.close_time().map(|at| at + PROVIDER_ROUTE_CLOSE_GRACE)
                            })
                            .min(),
                    },
                }
            };
            // The forwarder drops reads on deadline or cancellation and
            // mutations on their execution bound, cancelling this wait too.
            wait.wait(changed).await;
        }
    }

    pub(crate) async fn route_lease_is_open(&self, lease: &FederatedRouteLease) -> bool {
        self.state
            .lock()
            .await
            .routes
            .iter()
            .any(|route| Arc::ptr_eq(&route.activity, &lease.activity) && route.is_open())
    }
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
                .chain(state.uncertain_claims.keys())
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
                        && !scope.activity.is_ending()
                        && !attempted.contains(&(*peer, scope.record.scope_ref.clone()))
                        && !state.routes.iter().any(|route| {
                            route.scope_ref() == Some(scope.record.scope_ref.as_str())
                                && !route.is_open()
                        })
                })
                .min_by_key(|(_, scope)| scope.activity.last_used())
                .map(|(key, scope)| (key.clone(), scope.record.scope_ref.clone()));
            if let Some((key, reference)) = victim {
                attempted.insert((key.0, reference.clone()));
                // Waiting out a route's close grace here would hold the state
                // every peer's dispatch shares. A claim whose routes are still
                // draining keeps its scope budget until a later poll ends it.
                let drained = self
                    .close_matching_routes(state, |route| {
                        route.scope_ref() == Some(reference.as_str())
                    })
                    .is_ok()
                    && state.scope_drain(&reference).is_empty();
                if let Some(epoch) = state
                    .claims
                    .get(&key)
                    .filter(|_| drained)
                    .map(|scope| scope.record.scope_epoch)
                {
                    let ended = self
                        .apply_scopes(vec![], vec![ScopeEnd::new(&reference, epoch)])
                        .await;
                    if ended.is_ok_and(|reply| reply.end_results.len() == 1) {
                        state.claims.remove(&key);
                        self.forget_ended_route_classes(state);
                    }
                }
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
        selector: Option<&ScopeSelector>,
        task: Arc<crate::subc::RouteCloseTask>,
    ) {
        let mut state = self.state.lock().await;
        for route in &mut state.routes {
            if route.module == module
                && route.surface == surface
                && route.selector.as_ref() == selector
                && route.identity.harness == identity.harness
                && route.identity.session == identity.session
                && route.identity.build_class != identity.build_class
                && route.close_task.is_none()
            {
                route.close_task = Some(Arc::clone(&task));
            }
        }
        self.route_changed.notify_waiters();
    }
    pub(crate) async fn begin_watch_close(
        &self,
        module: &str,
        surface: CallSurfaceKind,
        identity: &subc_protocol::BindIdentity,
        selector: Option<&ScopeSelector>,
        task: Arc<crate::subc::RouteCloseTask>,
    ) -> bool {
        let mut state = self.state.lock().await;
        let matches = |route: &ClaimRoute| {
            route.module == module
                && route.surface == surface
                && route.selector.as_ref() == selector
                && route.identity.harness == identity.harness
                && route.identity.session == identity.session
                && route.is_open()
        };
        // A new subscription may have reused the route since its idle close was scheduled.
        if state
            .routes
            .iter()
            .any(|route| matches(route) && route.activity.pins.load(Ordering::SeqCst) != 0)
        {
            return false;
        }
        for route in &mut state.routes {
            if matches(route) {
                route.close_task = Some(Arc::clone(&task));
            }
        }
        self.route_changed.notify_waiters();
        true
    }

    /// Marks an idle claim ending and starts closing its routes. The caller
    /// then releases the state lock and runs `finish_eviction`.
    fn begin_eviction(
        &self,
        state: &mut ScopeState,
        key: &(PublicKey, String),
    ) -> Result<ClaimEviction, String> {
        let scope = state
            .claims
            .get(key)
            .ok_or("claim eviction lost its scope")?;
        scope.activity.ending.store(true, Ordering::SeqCst);
        let eviction = ClaimEviction {
            key: key.clone(),
            reference: scope.record.scope_ref.clone(),
            epoch: scope.record.scope_epoch,
            activity: Arc::clone(&scope.activity),
            changed: Arc::clone(&self.route_changed),
        };
        self.close_matching_routes(state, |route| {
            route.scope_ref() == Some(eviction.reference.as_str())
        })?;
        Ok(eviction)
    }

    /// Waits for the evicted claim's routes to close and their provider grace
    /// to pass, then ends its scope. Runs without holding the state lock
    /// across any wait or daemon call: the claim stays budgeted and unusable
    /// meanwhile, so other calls (and other peers) carry on.
    async fn finish_eviction(&self, eviction: ClaimEviction) -> Result<(), String> {
        let owned = |state: &ScopeState| {
            state
                .claims
                .get(&eviction.key)
                .is_some_and(|scope| Arc::ptr_eq(&scope.activity, &eviction.activity))
        };
        loop {
            let changed = self.route_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = {
                let mut state = self.state.lock().await;
                if !owned(&state) {
                    // A roster change retired the claim and ended its scope.
                    return Ok(());
                }
                self.close_matching_routes(&mut state, |route| {
                    route.scope_ref() == Some(eviction.reference.as_str())
                })?;
                state.scope_drain(&eviction.reference)
            };
            if wait.is_empty() {
                break;
            }
            wait.wait(changed).await;
        }
        let reply = self
            .apply_scopes(
                vec![],
                vec![ScopeEnd::new(&eviction.reference, eviction.epoch)],
            )
            .await?;
        if reply.end_results.len() != 1 {
            return Err("claim eviction end was not acknowledged".into());
        }
        let mut state = self.state.lock().await;
        if owned(&state) {
            state.claims.remove(&eviction.key);
            self.forget_ended_route_classes(&state);
        }
        Ok(())
    }

    /// Drop the dispatcher's records of which build class (release build or
    /// not) each route was bound with, for routes whose scope is
    /// neither a live base epoch nor a live claim here. Called after a scope
    /// leaves this state, so the records stay bounded by the live scopes.
    fn forget_ended_route_classes(&self, state: &ScopeState) {
        let Some(dispatch) = self.dispatch.upgrade() else {
            return;
        };
        let live: HashSet<(&str, u64)> = state
            .bases
            .values()
            .map(|base| &base.record)
            .chain(state.claims.values().map(|claim| &claim.record))
            .map(|record| (record.scope_ref.as_str(), record.scope_epoch))
            .collect();
        dispatch.forget_route_build_classes(|scope_ref, epoch| {
            epoch.is_some_and(|epoch| live.contains(&(scope_ref, epoch)))
        });
    }

    /// Starts closing every matching open route and drops routes whose close
    /// grace has passed. It never waits for a close to return: a close still
    /// running keeps its route's credit, and callers that need it gone wait
    /// after releasing the state lock.
    fn close_matching_routes(
        &self,
        state: &mut ScopeState,
        matches: impl Fn(&ClaimRoute) -> bool,
    ) -> Result<(), String> {
        let before = state.routes.len();
        let mut closed = false;
        for route in &mut state.routes {
            if !matches(route) {
                continue;
            }
            if route.is_open() {
                if route.activity.pins.load(Ordering::SeqCst) != 0 {
                    return Err("route is still in use".into());
                }
                self.start_owned_route_close(route)?;
                closed = true;
            }
        }
        state
            .routes
            .retain(|route| !route.close_time().is_some_and(release_after_close));
        if closed || state.routes.len() != before {
            self.route_changed.notify_waiters();
        }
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
        origin: Option<&serde_json::Value>,
        max_claims: usize,
        module_window: usize,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        self.prepare_route(
            peer,
            module,
            surface,
            identity,
            claim,
            origin,
            max_claims,
            module_window,
            false,
            false,
        )
        .await
    }

    pub(crate) fn check_deferred(
        &self,
        module: &str,
        surface: CallSurfaceKind,
        name: &str,
    ) -> Result<(), &'static str> {
        let providers = self.deferred_providers.read().map_err(|_| "fed_busy")?;
        let declarations = providers.get(module).ok_or("fed_busy")?;
        let surface = match surface {
            CallSurfaceKind::Tool => "tool",
            CallSurfaceKind::Management => "management",
        };
        if declarations.get(&format!("{surface}:{name}")) == Some(&true) {
            Ok(())
        } else {
            Err("fed_not_deferrable")
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_deferred_claim(
        &self,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        identity: subc_protocol::BindIdentity,
        claim: Option<&serde_json::Value>,
        origin: Option<&serde_json::Value>,
        max_claims: usize,
        module_window: usize,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        self.prepare_route(
            peer,
            module,
            surface,
            identity,
            claim,
            origin,
            max_claims,
            module_window,
            false,
            true,
        )
        .await
    }

    pub(crate) async fn prepare_watch(
        &self,
        peer: PublicKey,
        module: &str,
        identity: subc_protocol::BindIdentity,
        timings: &mut crate::subc::PeerDispatchTimings,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        let selector = timings
            .measure(
                crate::subc::PeerDispatchStage::Scope,
                self.selector_for_provider(peer, module),
            )
            .await
            .map_err(|_| "fed_busy")?;
        let lease = timings
            .measure(
                crate::subc::PeerDispatchStage::BindRoute,
                self.bind_route(
                    peer,
                    module,
                    CallSurfaceKind::Management,
                    identity,
                    selector.clone(),
                    true,
                ),
            )
            .await
            .map_err(|_| "fed_busy")?;
        Ok(crate::forwarder::PreparedDispatch {
            selector,
            _lease: Some(lease),
            ..Default::default()
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_route(
        &self,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        identity: subc_protocol::BindIdentity,
        claim: Option<&serde_json::Value>,
        origin: Option<&serde_json::Value>,
        max_claims: usize,
        _module_window: usize,
        watch: bool,
        deferred: bool,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        let claim = claim
            .map(crate::claims::Claim::parse)
            .transpose()
            .map_err(|_| "fed_bad_call")?;
        let origin = origin
            .map(crate::claims::Origin::parse)
            .transpose()
            .map_err(|_| "fed_bad_call")?;
        let declares = self
            .providers
            .read()
            .map_err(|_| "fed_busy")?
            .contains_key(module);
        if deferred && claim.is_none() {
            return Err("fed_bad_call");
        }
        if !deferred && claim.as_ref().is_some_and(|claim| claim.requires_support()) && !declares {
            return Err("fed_claim_unsupported");
        }
        if !deferred && !declares {
            // Providers without scope-federated/v1 cannot receive attribution.
            return Ok(crate::forwarder::PreparedDispatch::default());
        }
        let selector = self
            .base_selector(peer, module, false)
            .await
            .map_err(|_| "fed_busy")?
            .ok_or("fed_busy")?;
        let base_selector = selector;
        let mut state = self.state.lock().await;
        let (selector, mut lease) = loop {
            let now = tokio::time::Instant::now();
            self.cleanup_uncertain_claims(&mut state).await;
            if state.bases.get(&peer).is_none_or(|base| {
                !base.trusted
                    || base.record.scope_ref != base_selector.scope_ref
                    || Some(base.record.scope_epoch) != base_selector.scope_epoch
            }) {
                return Err("fed_busy");
            }
            self.close_matching_routes(&mut state, |route| {
                route.activity.pins.load(Ordering::SeqCst) == 0
                    && now.saturating_duration_since(route.activity.last_used())
                        >= Duration::from_secs(60)
            })
            .map_err(|_| "fed_busy")?;
            if claim.is_none() && origin.is_none() {
                break (
                    base_selector.clone(),
                    ClaimLease(Vec::new(), Arc::clone(&self.route_changed)),
                );
            }
            // Deferred routes cannot reuse an ordinary scope: their binds must
            // fail closed if the provider loses federated-scope support.
            let identity = crate::claims::replay_identity(
                claim.as_ref().map(crate::claims::Claim::canonical_value),
                origin.as_ref().map(crate::claims::Origin::wire).as_ref(),
            )
            .expect("attribution is present")
            .to_string();
            let key = (
                peer,
                if deferred {
                    format!("deferred:{identity}")
                } else {
                    identity
                },
            );
            if state
                .claims
                .get(&key)
                .is_some_and(|scope| scope.activity.is_ending())
            {
                // An eviction is ending this claim's scope. Once it finishes
                // (or gives up), the next pass creates or reuses the claim.
                let notify = Arc::clone(&self.route_changed);
                let changed = notify.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                drop(state);
                changed.await;
                state = self.state.lock().await;
                continue;
            }
            if state
                .needs_claim_creation(&key, now)
                .map_err(|_| "fed_busy")?
            {
                if max_claims == 0 {
                    return Err("fed_busy");
                }
                if let Some(victim) = state
                    .claim_victim(peer, max_claims)
                    .map_err(|_| "fed_busy")?
                {
                    // The victim's route-close grace is long. Wait it out
                    // without the state lock, then place this call afresh.
                    let eviction = self
                        .begin_eviction(&mut state, &victim)
                        .map_err(|_| "fed_busy")?;
                    drop(state);
                    self.finish_eviction(eviction)
                        .await
                        .map_err(|_| "fed_busy")?;
                    state = self.state.lock().await;
                    continue;
                }
                if state.bases.len() + state.live_claim_count() >= 2048 {
                    return Err("fed_busy");
                }
                let base = state.bases.get(&peer).ok_or("fed_busy")?;
                let mut attributes = base
                    .record
                    .attributes
                    .federated
                    .clone()
                    .expect("base facts")
                    .with_remote_claim(claim.as_ref().map(crate::claims::Claim::remote_claim))
                    .with_origin_principal(origin.as_ref().map(|origin| origin.principal.clone()))
                    .with_project(origin.as_ref().and_then(|origin| origin.project.clone()));
                attributes.stamp_required = deferred;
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
                // The daemon may commit before its reply is lost or this future
                // is cancelled. Keep the ref budgeted until an end is confirmed.
                state.uncertain_claims.insert(key.clone(), record.clone());
                state
                    .claim_creations
                    .push_back((tokio::time::Instant::now(), peer));
                let reply = match self.apply_scopes(vec![record.clone()], vec![]).await {
                    Ok(reply) => reply,
                    Err(error) => {
                        tracing::warn!(target:"runtime",%error,"claim creation was not acknowledged");
                        self.cleanup_uncertain_claims(&mut state).await;
                        return Err("fed_busy");
                    }
                };
                if reply.results.len() != 1
                    || reply.results[0].scope_ref != record.scope_ref
                    || reply.results[0].scope_epoch != record.scope_epoch
                {
                    self.cleanup_uncertain_claims(&mut state).await;
                    return Err("fed_busy");
                }
                state.uncertain_claims.remove(&key);
                if reply.results[0].outcome == ScopeRecordOutcome::Refused {
                    return Err("fed_busy");
                }
                state.claims.insert(
                    key.clone(),
                    ClaimScope {
                        record,
                        activity: ClaimActivity::new(now),
                    },
                );
            }
            let principal = self
                .providers
                .read()
                .map_err(|_| "fed_busy")?
                .get(module)
                .cloned()
                .flatten()
                .ok_or("fed_busy")?;
            let carried = state
                .claims
                .get(&key)
                .expect("claim retained under state lock")
                .record
                .carriers
                .iter()
                .any(|carrier| carrier.principal == principal);
            if !carried {
                let mut record = state.claims[&key].record.clone();
                record.carriers.push(
                    ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])),
                );
                let reply = self
                    .apply_scopes(vec![record.clone()], vec![])
                    .await
                    .map_err(|_| "fed_busy")?;
                if reply.results.len() != 1
                    || reply.results[0].outcome == ScopeRecordOutcome::Refused
                {
                    return Err("fed_busy");
                }
                state
                    .claims
                    .get_mut(&key)
                    .expect("claim retained under state lock")
                    .record = record;
            }
            let scope = &state.claims[&key];
            *scope
                .activity
                .used
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = now;
            // Pin the claim before any route wait releases the state lock, so
            // it cannot be picked for eviction meanwhile.
            scope.activity.pins.fetch_add(1, Ordering::SeqCst);
            break (
                ScopeSelector::new(
                    self.owner.clone(),
                    &scope.record.scope_ref,
                    Some(scope.record.scope_epoch),
                ),
                ClaimLease(
                    vec![Arc::clone(&scope.activity)],
                    Arc::clone(&self.route_changed),
                ),
            );
        };
        loop {
            let notify = Arc::clone(&self.route_changed);
            let changed = notify.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = match self.try_reserve_route(
                &mut state,
                peer,
                module,
                surface,
                &identity,
                Some(&selector),
                watch,
            )? {
                RouteReservation::Ready(activity) => {
                    activity.pins.fetch_add(1, Ordering::SeqCst);
                    lease.0.push(activity);
                    break;
                }
                RouteReservation::Wait(wait) => wait,
            };
            drop(state);
            wait.wait(changed).await;
            state = self.state.lock().await;
            if !state.selector_current(peer, &selector) {
                return Err("fed_busy");
            }
        }
        drop(state);
        Ok(crate::forwarder::PreparedDispatch {
            selector: Some(selector),
            _lease: Some(Arc::new(lease)),
            ..Default::default()
        })
    }

    /// Reserves route credit for one call without waiting. When a close must
    /// return or a provider grace must pass first, it says what to wait for;
    /// the caller waits with the state lock released and tries again.
    #[allow(clippy::too_many_arguments)]
    fn try_reserve_route(
        &self,
        state: &mut ScopeState,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        identity: &subc_protocol::BindIdentity,
        selector: Option<&ScopeSelector>,
        watch: bool,
    ) -> Result<RouteReservation, &'static str> {
        // Release credit whose grace has passed since the last sweep.
        self.close_matching_routes(state, |_| false)
            .map_err(|_| "fed_busy")?;
        // Finish a previous close before the SDK reuses this managed key.
        // The closing route remains counted against peer and stack limits
        // throughout the provider's GOODBYE delivery grace.
        let closing: Vec<_> = state
            .routes
            .iter()
            .filter(|route| {
                route.peer == peer
                    && route.module == module
                    && route.surface == surface
                    && route.selector.as_ref() == selector
                    && route.identity.harness == identity.harness
                    && route.identity.session == identity.session
            })
            .filter_map(|route| route.close_task.as_ref())
            .filter(|task| !task.is_finished())
            .cloned()
            .collect();
        if !closing.is_empty() {
            return Ok(RouteReservation::Wait(RouteWait {
                closes: closing,
                until: None,
            }));
        }
        let existing = state.routes.iter().position(|route| {
            route.peer == peer
                && route.module == module
                && route.is_open()
                && route.surface == surface
                && route.watch == watch
                && route.selector.as_ref() == selector
                && route.identity.harness == identity.harness
                && route.identity.session == identity.session
                && route.identity.build_class == identity.build_class
        });
        let index = if let Some(index) = existing {
            index
        } else {
            let peer_full = state
                .routes
                .iter()
                .filter(|route| route.peer == peer)
                .count()
                >= 256;
            if peer_full || state.routes.len() >= 4096 {
                if let Ok(Some(index)) = state.route_victim(peer) {
                    let route = &state.routes[index];
                    let victim = (
                        route.peer,
                        route.selector.clone(),
                        route.module.clone(),
                        route.surface,
                        route.identity.clone(),
                        route.watch,
                    );
                    self.close_matching_routes(state, |route| {
                        route.peer == victim.0
                            && route.selector == victim.1
                            && route.module == victim.2
                            && route.surface == victim.3
                            && route.identity.harness == victim.4.harness
                            && route.identity.session == victim.4.session
                            && route.identity.build_class == victim.4.build_class
                            && route.watch == victim.5
                    })
                    .map_err(|_| "fed_busy")?;
                }
                if state.routes.len() >= 4096
                    || state
                        .routes
                        .iter()
                        .filter(|route| route.peer == peer)
                        .count()
                        >= 256
                {
                    let draining = || {
                        state
                            .routes
                            .iter()
                            .filter(|route| !peer_full || route.peer == peer)
                    };
                    let wait = RouteWait {
                        closes: draining()
                            .filter_map(|route| route.close_task.as_ref())
                            .filter(|task| !task.is_finished())
                            .cloned()
                            .collect(),
                        until: draining()
                            .filter_map(|route| {
                                route.close_time().map(|at| at + PROVIDER_ROUTE_CLOSE_GRACE)
                            })
                            .min(),
                    };
                    if wait.is_empty() {
                        return Err("fed_busy");
                    }
                    return Ok(RouteReservation::Wait(wait));
                }
            }
            state.routes.push(ClaimRoute {
                peer,
                module: module.into(),
                surface,
                watch,
                selector: selector.cloned(),
                identity: identity.clone(),
                activity: ClaimActivity::new(tokio::time::Instant::now()),
                closed_at: None,
                close_task: None,
            });
            state.routes.len() - 1
        };
        let activity = Arc::clone(&state.routes[index].activity);
        *activity.used.lock().unwrap_or_else(|p| p.into_inner()) = tokio::time::Instant::now();
        Ok(RouteReservation::Ready(activity))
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
        self.cleanup_uncertain_claims(&mut state).await;
        self.close_matching_routes(&mut state, |route| {
            route.activity.pins.load(Ordering::SeqCst) == 0
                && route.activity.last_used().elapsed() >= Duration::from_secs(60)
        })?;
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
                let attributes = paired_scope_attributes(
                    federated_class(peer.entry.device_class),
                    peer.key.fingerprint(),
                    format!(
                        "{}:{}",
                        reader.shared.store.incarnation(),
                        peer.ceremony_counter
                    ),
                    peer_name,
                    peer.machine_id,
                    reader.shared.catalog.supports_call_origin(),
                );
                peers.push(ScopePeer {
                    key: peer.key,
                    attributes,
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
        end.extend(
            state
                .uncertain_claims
                .iter()
                .filter(|((peer, _), _)| retired.contains(peer))
                .map(|(_, record)| ScopeEnd::new(&record.scope_ref, record.scope_epoch)),
        );
        let results = if full {
            self.sync_scopes(upsert.clone()).await?.results
        } else if !upsert.is_empty() || !end.is_empty() {
            let reply = self.apply_scopes(upsert.clone(), end.clone()).await?;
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
            refused_ends.extend(
                state
                    .uncertain_claims
                    .iter()
                    .filter(|((peer, _), _)| refused.contains(peer))
                    .map(|(_, record)| ScopeEnd::new(&record.scope_ref, record.scope_epoch)),
            );
            retired.extend(refused);
            let reply = self.apply_scopes(vec![], refused_ends.clone()).await?;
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
        state
            .uncertain_claims
            .retain(|(peer, _), _| !retired.contains(peer));
        for route in &mut state.routes {
            if retired.contains(&route.peer) && route.is_open() {
                // The route keeps its credit until the close returns and its
                // grace passes (`close_time` takes the later of the two), so
                // nothing here waits for the close under the state lock.
                if route.selector.is_none() {
                    self.start_owned_route_close(route)?;
                }
                route.closed_at = Some(tokio::time::Instant::now());
            }
        }
        state.bases = bases;
        state.renames.retain(|key, _| waiting.contains(key));
        self.forget_ended_route_classes(&state);
        self.route_changed.notify_waiters();
        Ok(())
    }

    /// Give the provider permission to open onward scoped routes only to Cingulate
    /// before dispatch. The daemon adds this authority without closing existing routes.
    pub(crate) async fn selector_for_provider(
        &self,
        peer: PublicKey,
        module: &str,
    ) -> Result<Option<ScopeSelector>, String> {
        self.base_selector(peer, module, true).await
    }

    async fn base_selector(
        &self,
        peer: PublicKey,
        module: &str,
        install_carrier: bool,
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
            None => return Ok(None),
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
            install_carrier
                && !base
                    .record
                    .carriers
                    .iter()
                    .any(|carrier| &carrier.principal == principal)
        }) {
            let mut record = base.record.clone();
            record
                .carriers
                .push(ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])));
            let reply = self.apply_scopes(vec![record.clone()], vec![]).await?;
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
                end.extend(
                    state
                        .uncertain_claims
                        .iter()
                        .filter(|((key, _), _)| *key == peer)
                        .map(|(_, record)| ScopeEnd::new(&record.scope_ref, record.scope_epoch)),
                );
                let ended = self.apply_scopes(vec![], end.clone()).await?;
                check_results(&ended.results, 0)?;
                if ended.end_results.len() != end.len() {
                    return Err("scope reply did not account for refused carrier end".into());
                }
                state.claims.retain(|(key, _), _| *key != peer);
                state.uncertain_claims.retain(|(key, _), _| *key != peer);
                self.forget_ended_route_classes(&state);
                for route in &mut state.routes {
                    if route.peer == peer && route.is_open() {
                        // As for a retired peer: the route keeps its credit
                        // until the close returns and its grace passes.
                        if route.selector.is_none() {
                            self.start_owned_route_close(route)?;
                        }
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
    // The daemon's LATE_MODULE_GOODBYE_DEADLINE (DEFAULT_DRAIN_TIMEOUT)
    // bounds delivery of GOODBYE to a provider with a full writer queue.
    closed_at.elapsed() >= PROVIDER_ROUTE_CLOSE_GRACE
}

fn federated_class(class: Option<DeviceClass>) -> FederatedPeerClass {
    match class {
        Some(DeviceClass::Computer) => FederatedPeerClass::Computer,
        Some(DeviceClass::Phone) => FederatedPeerClass::Phone,
        Some(DeviceClass::Sim) => FederatedPeerClass::Sim,
        Some(DeviceClass::App) => FederatedPeerClass::App,
        None => FederatedPeerClass::Unknown,
    }
}

fn paired_scope_attributes(
    class: FederatedPeerClass,
    fingerprint: String,
    pairing_id: String,
    name: String,
    machine_id: Option<String>,
    daemon_supports_origin: bool,
) -> FederatedAttributes {
    let mut attributes = FederatedAttributes::new(class, fingerprint, pairing_id, name);
    if daemon_supports_origin && class == FederatedPeerClass::Computer {
        attributes.peer_box_id = machine_id;
    }
    attributes
}

#[cfg(test)]
#[path = "federated_tests.rs"]
mod tests;
