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

// How long an eviction waits for its claim's route closes to return, on top
// of the provider grace after them. A close that never returns would
// otherwise hold the claim ending, and keep its peer from evicting again,
// until shutdown.
const EVICTION_CLOSE_BOUND: Duration = Duration::from_secs(30);

// Bounds a scope change, including retry delays and waiting for room in the
// SDK's writer queue. Some calls hold shared scope state and would otherwise
// stall every peer's dispatch.
const SCOPE_CALL_DEADLINE: Duration = Duration::from_secs(15);
const SCOPE_BUSY_INITIAL: Duration = Duration::from_millis(100);
const SCOPE_BUSY_MAX: Duration = Duration::from_secs(2);

async fn retry_busy_scope_call<
    T,
    F: std::future::Future<Output = Result<T, subc_client_rs::ScopeCallError>>,
>(
    mut send: impl FnMut() -> F,
) -> Result<T, subc_client_rs::ScopeCallError> {
    tokio::time::timeout(SCOPE_CALL_DEADLINE, async {
        let mut delay = SCOPE_BUSY_INITIAL;
        loop {
            match send().await {
                // The daemon has not established which launch owns the scope.
                // It refused the whole change, so the same generation can retry.
                Err(error) if error.code() == Some("busy") => {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(SCOPE_BUSY_MAX);
                }
                result => return result,
            }
        }
    })
    .await
    .unwrap_or(Err(subc_client_rs::ScopeCallError::Timeout))
}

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
    providers: Arc<StdRwLock<HashMap<String, crate::subc::FederatedProviderRegistration>>>,
    /// In-memory scope bookkeeping. Every peer's federated dispatch reads it,
    /// so it is a plain mutex held only for bookkeeping, never across an
    /// await: not a daemon call, a store write, a sleep or a close wait.
    state: StdMutex<ScopeState>,
    /// Orders daemon scope changes. The daemon refuses a generation at or
    /// below the last one it accepted, so allocating a generation and sending
    /// the call it numbers must not interleave with another scope call. A
    /// change holds it from planning, through its daemon call, to committing
    /// the reply into `state`, so no change is planned from state another one
    /// is about to replace. Never taken while `state` is held.
    control: Mutex<()>,
    dispatch: Weak<ConsumerDispatchShared>,
    windows: Arc<ModuleWindows>,
    route_changed: Arc<tokio::sync::Notify>,
    shutdown: CancellationToken,
    catalog: tokio::sync::watch::Receiver<CatalogWatchValue>,
    #[cfg(test)]
    roster_reads: AtomicU64,
    /// Fails the next scope generation allocation, once.
    #[cfg(test)]
    fail_next_generation: std::sync::atomic::AtomicBool,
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
    evictions: Vec<EvictionSlot>,
    claim_creations: VecDeque<(tokio::time::Instant, PublicKey)>,
    routes: Vec<ClaimRoute>,
    /// Peers whose base scope a daemon call is changing or ending. Their
    /// calls wait instead of binding to a scope that may be on its way out.
    applying_peers: HashSet<PublicKey>,
    /// Claims whose record a daemon call is changing. They take no calls
    /// until the reply is committed.
    applying_claims: HashSet<(PublicKey, String)>,
    /// Display labels waiting to be applied to claims that already carry
    /// their providers. A label never holds a call, so it is applied by a
    /// background refresh, at most one running per claim.
    label_refreshes: HashMap<(PublicKey, String), LabelRefresh>,
    /// Bumped by every committed change to `bases`, `claims` or
    /// `uncertain_claims`. A daemon reply is committed only while this still
    /// matches the revision its change was planned from.
    revision: u64,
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
    #[cfg(test)]
    fn claim_victim(
        &self,
        peer: PublicKey,
        max_claims: usize,
    ) -> Result<Option<(PublicKey, String)>, ()> {
        let peer_full = self.peer_claim_count(peer) >= max_claims;
        if !peer_full && self.bases.len() + self.live_claim_count() < 2048 {
            return Ok(None);
        }
        self.idle_claim_victim(peer, peer_full).map(Some).ok_or(())
    }

    fn eviction_running(&self, peer: PublicKey) -> bool {
        self.evictions
            .iter()
            .any(|entry| entry.victim.0 == peer && entry.completed.is_none())
    }

    fn idle_claim_victim(&self, peer: PublicKey, peer_full: bool) -> Option<(PublicKey, String)> {
        self.claims
            .iter()
            .filter(|((p, _), scope)| {
                (!peer_full || *p == peer)
                    && !self.eviction_running(*p)
                    && scope.activity.pins.load(Ordering::SeqCst) == 0
                    && !scope.activity.is_ending()
                    && !self.routes.iter().any(|route| {
                        route.scope_ref() == Some(scope.record.scope_ref.as_str())
                            && !route.is_open()
                    })
            })
            .min_by_key(|(_, scope)| scope.activity.last_used())
            .map(|(key, _)| key.clone())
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
            tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(), detail = %reason,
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

    /// Whether a daemon call is changing the scope `selector` names: the
    /// peer's base, or one of its claims. A call holding such a selector
    /// waits until the reply is committed instead of binding a route to it.
    fn selector_applying(&self, peer: PublicKey, selector: &ScopeSelector) -> bool {
        self.applying_peers.contains(&peer)
            || self.applying_claims.iter().any(|key| {
                key.0 == peer
                    && self
                        .claims
                        .get(key)
                        .is_some_and(|claim| claim.record.scope_ref == selector.scope_ref)
            })
    }
}

/// Marks peers and claims as having a daemon scope call in flight, and clears
/// the marks when dropped, whether the call was committed, failed or its
/// caller was cancelled. Waiting calls are woken either way.
struct ApplyingMarks<'a> {
    scopes: &'a FederatedScopes,
    peers: Vec<PublicKey>,
    claims: Vec<(PublicKey, String)>,
}

impl<'a> ApplyingMarks<'a> {
    fn new(
        scopes: &'a FederatedScopes,
        state: &mut ScopeState,
        peers: Vec<PublicKey>,
        claims: Vec<(PublicKey, String)>,
    ) -> Self {
        state.applying_peers.extend(peers.iter().copied());
        state.applying_claims.extend(claims.iter().cloned());
        Self {
            scopes,
            peers,
            claims,
        }
    }
}

impl Drop for ApplyingMarks<'_> {
    fn drop(&mut self) {
        // A poisoned state refuses every later access, so there is nothing
        // left to unblock.
        if let Ok(mut state) = crate::lock_poison::lock_or_refuse(&self.scopes.state) {
            for peer in &self.peers {
                state.applying_peers.remove(peer);
            }
            for claim in &self.claims {
                state.applying_claims.remove(claim);
            }
        }
        self.scopes.route_changed.notify_waiters();
    }
}

/// An idle claim whose scope end is being sent: one `fit_base_budget` picked
/// to keep the daemon's scope budget, or one an eviction has drained. It is marked ending under the same state
/// lock hold that confirmed it idle and still owned, so no call is placed on
/// it while its end is in flight. Dropping it settles the claim: an
/// acknowledged end removes it. Any other outcome (the end failed, its reply
/// was lost, or the caller was cancelled) may still have ended the scope, so
/// the claim moves to `uncertain_claims`, where it stays budgeted and
/// unusable until the uncertain-claim cleanup ends it.
struct ClaimEnd<'a> {
    scopes: &'a FederatedScopes,
    key: (PublicKey, String),
    reference: String,
    epoch: u64,
    record: ScopeRecord,
    activity: Arc<ClaimActivity>,
    acknowledged: bool,
}

impl<'a> ClaimEnd<'a> {
    fn start(scopes: &'a FederatedScopes, key: (PublicKey, String), scope: &ClaimScope) -> Self {
        scope.activity.ending.store(true, Ordering::SeqCst);
        Self {
            scopes,
            key,
            reference: scope.record.scope_ref.clone(),
            epoch: scope.record.scope_epoch,
            record: scope.record.clone(),
            activity: Arc::clone(&scope.activity),
            acknowledged: false,
        }
    }
}

impl Drop for ClaimEnd<'_> {
    fn drop(&mut self) {
        // A poisoned state refuses every later access, so the claim can no
        // longer be used either way.
        if let Ok(mut state) = crate::lock_poison::lock_or_refuse(&self.scopes.state) {
            let owned = state
                .claims
                .get(&self.key)
                .is_some_and(|scope| Arc::ptr_eq(&scope.activity, &self.activity));
            // A claim no longer owned was retired, and its scope ended, by a
            // roster change meanwhile.
            if owned {
                state.claims.remove(&self.key);
                if !self.acknowledged {
                    state
                        .uncertain_claims
                        .insert(self.key.clone(), self.record.clone());
                }
                state.revision += 1;
                self.scopes.forget_ended_route_classes(&state);
            }
        }
        self.scopes.route_changed.notify_waiters();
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

/// What one placement step needs to know about the call being placed.
struct PlacementRequest<'r> {
    peer: PublicKey,
    module: &'r str,
    /// The claim scope's key; `None` for a call without attribution, which
    /// runs under the peer's base scope.
    key: Option<&'r (PublicKey, String)>,
    claim: Option<&'r crate::claims::Claim>,
    origin: Option<&'r crate::claims::Origin>,
    base_selector: &'r ScopeSelector,
    max_claims: usize,
    waiter: &'r Arc<PlacementWaiter>,
    /// Whether the caller holds `control`, which a daemon call needs.
    controlled: bool,
    now: tokio::time::Instant,
}

/// The next step in placing a call under a scope.
enum Placement<'a> {
    /// Bind under this selector; the lease pins the claim, if any.
    Ready(ScopeSelector, ClaimLease),
    /// Another change is under way; wait for it and plan again.
    Wait,
    /// A daemon call is needed; take `control` and plan again.
    NeedControl,
    /// End this idle claim first, then plan again.
    Evict(ClaimEviction),
    /// Create the claim scope. It is budgeted as uncertain until the reply
    /// is committed.
    Create {
        key: (PublicKey, String),
        record: ScopeRecord,
        marks: ApplyingMarks<'a>,
    },
    /// Add a carrier or refresh the display label of a pinned claim.
    Update {
        key: (PublicKey, String),
        record: ScopeRecord,
        lease: ClaimLease,
        marks: ApplyingMarks<'a>,
        planned: u64,
    },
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
    /// A change to this claim's display label was sent but its outcome is
    /// unknown, so the daemon may hold a label other than `record`'s. The
    /// next valid label a call brings is applied even if it matches.
    label_unknown: bool,
}

/// A display label waiting for [`FederatedScopes::refresh_claim_label`].
struct LabelRefresh {
    label: subc_protocol::scope::RemoteClaim,
    running: bool,
}

struct ClaimRoute {
    peer: PublicKey,
    module: String,
    surface: CallSurfaceKind,
    watch: bool,
    selector: Option<ScopeSelector>,
    target_pin: Option<subc_control::RouteTargetPin>,
    identity: subc_protocol::BindIdentity,
    activity: Arc<ClaimActivity>,
    closed_at: Option<tokio::time::Instant>,
    close_task: Option<Arc<crate::subc::RouteCloseTask>>,
}

#[cfg(test)]
thread_local! {
    static BUILD_CLASS_KEY_CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl ClaimRoute {
    fn build_class_key(&self) -> crate::subc::RouteBuildClassKey {
        #[cfg(test)]
        BUILD_CLASS_KEY_CONSTRUCTIONS.with(|count| count.set(count.get() + 1));
        crate::subc::RouteBuildClassKey::for_provider(
            &self.module,
            self.surface,
            &self.identity,
            self.selector.as_ref(),
            self.target_pin.as_ref(),
        )
    }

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

/// A claim that an eviction marked ending while its routes drain. Dropping
/// it before the end is sent (the drain failed or the runtime shut down)
/// clears the mark and wakes waiters: the end never went out, so a claim
/// still present is usable again. Once the end is about to be sent, a
/// `ClaimEnd` takes the claim over and settles it instead.
struct ClaimEviction {
    key: (PublicKey, String),
    reference: String,
    activity: Arc<ClaimActivity>,
    changed: Arc<tokio::sync::Notify>,
    /// Cleared when a `ClaimEnd` takes the claim over.
    clear_on_drop: bool,
}

/// A pending end occupies its victim's existing slot. After it acknowledges,
/// the slot is reserved for the placement that waited for it, until that caller
/// consumes it, times out or is cancelled.
struct EvictionSlot {
    victim: (PublicKey, String),
    requester: PublicKey,
    waiter: Weak<PlacementWaiter>,
    completed: Option<bool>,
}

struct PlacementWaiter {
    booked: std::sync::atomic::AtomicBool,
    changed: Arc<tokio::sync::Notify>,
}

impl Drop for PlacementWaiter {
    fn drop(&mut self) {
        if self.booked.load(Ordering::Relaxed) {
            self.changed.notify_waiters();
        }
    }
}

impl Drop for ClaimEviction {
    fn drop(&mut self) {
        if self.clear_on_drop {
            self.activity.ending.store(false, Ordering::SeqCst);
        }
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
        // Only dispatches that may run under the current scope hold a rename.
        self.0.lock_state().scope_dispatches == 0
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
        let scope_dispatches = state.scope_dispatches.checked_add(1)?;
        state.inbound_dispatches = state.inbound_dispatches.checked_add(1)?;
        state.scope_dispatches = scope_dispatches;
        Some(InboundDispatchGuard {
            authority: Arc::downgrade(self),
            scope: true,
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

/// What a base scope's epoch stands for. Other facts need another epoch.
fn scope_facts(attributes: &FederatedAttributes, trusted: bool) -> Result<String, String> {
    serde_json::to_string(&(attributes, trusted)).map_err(|error| error.to_string())
}

/// Whether the daemon refused a record only because it knows a later epoch of the
/// scope. That says nothing about the peer.
fn refused_for_its_epoch(result: &ScopeRecordResult) -> bool {
    use subc_protocol::error_codes::{SCOPE_EPOCH_ENDED, SCOPE_EPOCH_REGRESSED};
    result.outcome == ScopeRecordOutcome::Refused
        && matches!(
            result.code.as_deref(),
            Some(SCOPE_EPOCH_REGRESSED | SCOPE_EPOCH_ENDED)
        )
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
            // The message of such a refusal names the epoch, which is another one
            // at each try. The log says once what is wrong with a peer.
            let message = result
                .message
                .as_ref()
                .filter(|_| !refused_for_its_epoch(result));
            state.refuse_peer(
                key,
                format!("daemon refused scope: {:?}: {message:?}", result.code),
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
            daemon_version = %fed_core::pairing::display_safe(daemon_version.unwrap_or("unknown")),
            "federated scopes are unavailable: the daemon does not advertise scope-federated/v1; on-behalf-v1 won't be offered"),
        Err(error) => {
            tracing::warn!(target: "runtime", %error, "federated scope initialization failed")
        }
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
            dispatch: Arc::downgrade(&self.shared.dispatch),
            windows: Arc::default(),
            route_changed: Arc::default(),
            shutdown: self.shared.shutdown.clone(),
            catalog: self.shared.catalog_tx.subscribe(),
            #[cfg(test)]
            roster_reads: AtomicU64::new(0),
            #[cfg(test)]
            fail_next_generation: Default::default(),
            state: StdMutex::new(ScopeState {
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
            tracing::error!(target: "runtime", %error,
                "federated scope reconciliation failed; stopping");
            self.shared.shutdown.cancel();
        }
        result
    }

    pub(super) async fn reconcile_idle_scope_routes(&self) {
        let Some(scopes) = self.shared.dispatch.federated_scopes.get() else {
            return;
        };
        let _order = scopes.control.lock().await;
        let result = scopes
            .lock_state()
            .and_then(|mut state| scopes.close_idle_routes(&mut state));
        if let Err(error) = result {
            tracing::error!(target: "runtime", %error,
                "federated route reconciliation failed; stopping");
            self.shared.shutdown.cancel();
        }
    }
}

impl FederatedScopes {
    pub(crate) fn provider_registration(
        &self,
        module: &str,
    ) -> Result<Option<crate::subc::FederatedProviderRegistration>, &'static str> {
        Ok(self
            .providers
            .read()
            .map_err(|_| "fed_busy")?
            .get(module)
            .cloned())
    }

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
            route.target_pin.as_ref(),
        );
        Ok(task)
    }

    /// The scope bookkeeping, refused once a panic poisoned it: it decides
    /// which scope a peer's call runs under, so a half-updated copy must not
    /// be trusted. After a panic the lock fails closed instead of recovering
    /// the data.
    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, ScopeState>, String> {
        crate::lock_poison::lock_or_refuse(&self.state)
            .map_err(|_| "federated scope state is poisoned".to_string())
    }

    /// Sends `scope.apply` with a fresh generation, in generation order with
    /// every other scope change. Only a whole-call `busy` refusal retries.
    #[cfg(test)]
    async fn apply_scopes(
        &self,
        upsert: Vec<ScopeRecord>,
        end: Vec<ScopeEnd>,
    ) -> Result<ScopeApplyAck, String> {
        let order = self.control.lock().await;
        self.apply_scopes_held(&order, upsert, end).await
    }

    /// [`Self::apply_scopes`] for a caller that already holds `control` for
    /// the whole change it is making.
    async fn apply_scopes_held(
        &self,
        _order: &tokio::sync::MutexGuard<'_, ()>,
        upsert: Vec<ScopeRecord>,
        end: Vec<ScopeEnd>,
    ) -> Result<ScopeApplyAck, String> {
        let generation = self.generation().await?;
        retry_busy_scope_call(|| {
            self.handle
                .scope_apply(generation, upsert.clone(), end.clone())
        })
        .await
        .map_err(|error| error.to_string())
    }

    /// `scope.sync` counterpart of `apply_scopes`.
    #[cfg(test)]
    async fn sync_scopes(&self, records: Vec<ScopeRecord>) -> Result<ScopeSyncAck, String> {
        let order = self.control.lock().await;
        self.sync_scopes_held(&order, records).await
    }

    async fn sync_scopes_held(
        &self,
        _order: &tokio::sync::MutexGuard<'_, ()>,
        records: Vec<ScopeRecord>,
    ) -> Result<ScopeSyncAck, String> {
        let generation = self.generation().await?;
        retry_busy_scope_call(|| self.handle.scope_sync(generation, records.clone()))
            .await
            .map_err(|error| error.to_string())
    }

    /// End every claim whose creation the daemon never confirmed. They stay
    /// budgeted, and unusable, until an end is acknowledged.
    async fn cleanup_uncertain_claims(&self, order: &tokio::sync::MutexGuard<'_, ()>) {
        let (ends, planned) = match self.lock_state() {
            Ok(state) if !state.uncertain_claims.is_empty() => (
                state
                    .uncertain_claims
                    .values()
                    .map(|record| ScopeEnd::new(&record.scope_ref, record.scope_epoch))
                    .collect::<Vec<_>>(),
                state.revision,
            ),
            _ => return,
        };
        match self.apply_scopes_held(order, vec![], ends.clone()).await {
            Ok(reply)
                if reply.results.is_empty()
                    && reply.end_results.len() == ends.len()
                    && reply.end_results.iter().zip(&ends).all(|(result, end)| {
                        result.scope_ref == end.scope_ref && result.scope_epoch == end.scope_epoch
                    }) =>
            {
                let Ok(mut state) = self.lock_state() else {
                    return;
                };
                if state.revision != planned {
                    tracing::warn!(target:"runtime","scope state changed during uncertain-claim cleanup; it will be retried");
                    return;
                }
                state.uncertain_claims.retain(|_, record| {
                    !ends.iter().any(|end| {
                        end.scope_ref == record.scope_ref && end.scope_epoch == record.scope_epoch
                    })
                });
                state.revision += 1;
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
        target_pin: Option<&subc_control::RouteTargetPin>,
        watch: bool,
    ) -> Result<Arc<FederatedRouteLease>, String> {
        loop {
            let changed = self.route_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = {
                let mut state = self.lock_state()?;
                let applying = match &selector {
                    Some(selector) => {
                        if !state.bases.contains_key(&peer) {
                            return Err("peer has no federated base scope".into());
                        }
                        if state.selector_applying(peer, selector) {
                            // A daemon call is changing this scope. Bind once
                            // its reply is committed, never to a scope the
                            // daemon may be replacing or ending.
                            true
                        } else if !state.selector_current(peer, selector) {
                            return Err("federated scope ended while the call waited".into());
                        } else {
                            false
                        }
                    }
                    None => false,
                };
                if applying {
                    RouteWait::default()
                } else {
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
                        target_pin,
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
                }
            };
            // The forwarder drops reads on deadline or cancellation and
            // mutations on their execution bound, cancelling this wait too.
            wait.wait(changed).await;
        }
    }

    pub(crate) async fn route_lease_is_open(&self, lease: &FederatedRouteLease) -> bool {
        self.lock_state().is_ok_and(|state| {
            state
                .routes
                .iter()
                .any(|route| Arc::ptr_eq(&route.activity, &lease.activity) && route.is_open())
        })
    }

    /// Fit `bases` and the live claims into the daemon's scope budget by
    /// ending idle claims of retained peers, then by refusing new peers.
    /// Runs inside a reconcile, which holds `control`; `state` is only taken
    /// for bookkeeping between daemon calls.
    async fn fit_base_budget(
        &self,
        order: &tokio::sync::MutexGuard<'_, ()>,
        bases: &mut HashMap<PublicKey, BaseScope>,
    ) -> Result<(), String> {
        enum Step<'a> {
            Done,
            Continue,
            End(Box<ClaimEnd<'a>>),
        }
        let mut attempted = HashSet::new();
        loop {
            let step = {
                let mut state = self.lock_state()?;
                let state = &mut *state;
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
                    Step::Done
                } else {
                    let victim = state
                        .claims
                        .iter()
                        .filter(|((peer, _), scope)| {
                            retained(peer)
                                && !state.eviction_running(*peer)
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
                        // Waiting out a route's close grace here would hold
                        // every scope change. A claim whose routes are still
                        // draining keeps its scope budget until a later poll
                        // ends it.
                        let drained = self
                            .close_matching_routes(state, |route| {
                                route.scope_ref() == Some(reference.as_str())
                            })
                            .is_ok()
                            && state.scope_drain(&reference).is_empty();
                        match state.claims.get(&key).filter(|_| drained) {
                            // Mark the victim ending in the same lock hold that
                            // found it idle, so no call is placed on it while its
                            // end is in flight.
                            Some(scope) => Step::End(Box::new(ClaimEnd::start(self, key, scope))),
                            None => Step::Continue,
                        }
                    } else {
                        let peer = bases
                            .keys()
                            .filter(|peer| !state.bases.contains_key(peer))
                            .min_by_key(|peer| peer.fingerprint())
                            .copied()
                            .ok_or("existing federated scopes exceed the stack budget")?;
                        bases.remove(&peer);
                        state.refuse_peer(peer, "federated scope stack budget is full".into());
                        Step::Continue
                    }
                }
            };
            match step {
                Step::Done => return Ok(()),
                Step::Continue => {}
                Step::End(mut end) => {
                    let ended = self
                        .apply_scopes_held(
                            order,
                            vec![],
                            vec![ScopeEnd::new(&end.reference, end.epoch)],
                        )
                        .await;
                    end.acknowledged = ended.is_ok_and(|reply| reply.end_results.len() == 1);
                    drop(end);
                }
            }
        }
    }
    pub(crate) async fn note_route_rebound(
        &self,
        module: &str,
        surface: CallSurfaceKind,
        identity: &subc_protocol::BindIdentity,
        selector: Option<&ScopeSelector>,
        target_pin: Option<&subc_control::RouteTargetPin>,
        task: Arc<crate::subc::RouteCloseTask>,
    ) {
        let Ok(mut state) = self.lock_state() else {
            return;
        };
        for route in &mut state.routes {
            if route.module == module
                && route.surface == surface
                && route.selector.as_ref() == selector
                && route.target_pin.as_ref() == target_pin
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
        target_pin: Option<&subc_control::RouteTargetPin>,
        task: Arc<crate::subc::RouteCloseTask>,
    ) -> bool {
        let Ok(mut state) = self.lock_state() else {
            return false;
        };
        let matches = |route: &ClaimRoute| {
            route.module == module
                && route.surface == surface
                && route.selector.as_ref() == selector
                && route.target_pin.as_ref() == target_pin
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
            activity: Arc::clone(&scope.activity),
            changed: Arc::clone(&self.route_changed),
            clear_on_drop: true,
        };
        self.close_matching_routes(state, |route| {
            route.scope_ref() == Some(eviction.reference.as_str())
        })?;
        Ok(eviction)
    }

    /// Waits for the evicted claim's routes to close and for
    /// `PROVIDER_ROUTE_CLOSE_GRACE` to pass after each close (the daemon may
    /// still count a closed route's channel until then), then ends its scope. Runs without holding the state lock
    /// across any wait or daemon call: the claim stays budgeted and unusable
    /// meanwhile, so other calls (and other peers) carry on. Until the end is
    /// sent, giving up makes the claim usable again; from then on a
    /// `ClaimEnd` settles it.
    async fn finish_eviction(&self, mut eviction: ClaimEviction) -> Result<(), String> {
        let (key, activity) = (eviction.key.clone(), Arc::clone(&eviction.activity));
        let owned = |state: &ScopeState| {
            state
                .claims
                .get(&key)
                .is_some_and(|scope| Arc::ptr_eq(&scope.activity, &activity))
        };
        let drain_bound =
            tokio::time::Instant::now() + EVICTION_CLOSE_BOUND + PROVIDER_ROUTE_CLOSE_GRACE;
        loop {
            let changed = self.route_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = {
                let mut state = self.lock_state()?;
                if !owned(&state) {
                    // A roster change retired the claim and ended its scope.
                    return Ok(());
                }
                self.close_matching_routes(&mut state, |route| {
                    route.scope_ref() == Some(eviction.reference.as_str())
                })?;
                let wait = state.scope_drain(&eviction.reference);
                if !wait.is_empty() && tokio::time::Instant::now() >= drain_bound {
                    // A route close never returned. Nothing proves the scope
                    // can end cleanly, so quarantine the claim: it stays
                    // budgeted and unusable until uncertain-claim cleanup
                    // ends it, and this peer's eviction slot is freed.
                    if let Some(scope) = state.claims.remove(&key) {
                        state.uncertain_claims.insert(key.clone(), scope.record);
                        state.revision += 1;
                        self.forget_ended_route_classes(&state);
                    }
                    eviction.clear_on_drop = false;
                    return Err("claim eviction routes did not close within their bound".into());
                }
                wait
            };
            if wait.is_empty() {
                break;
            }
            tokio::select! {
                () = wait.wait(changed) => {}
                () = tokio::time::sleep_until(drain_bound) => {}
            }
        }
        // The claim is marked ending, so no call binds to it meanwhile. Once
        // the end is sent its outcome may be unknown, so the claim is handed
        // to a `ClaimEnd`, still marked, in the same lock hold that confirms
        // this eviction still owns it. If a roster change retired the claim
        // meanwhile, that retirement already ended its scope and nothing is
        // left to do here.
        let _order = self.control.lock().await;
        // The generation is allocated before the claim is handed over: if
        // that fails, or the runtime shuts down meanwhile, no end has gone
        // out, and dropping the eviction makes the claim usable again. Once
        // a `ClaimEnd` holds the claim, the end is sent at once and may have
        // reached the daemon whatever happens next.
        let generation = self.generation().await?;
        let mut end = {
            let state = self.lock_state()?;
            let Some(scope) = state
                .claims
                .get(&eviction.key)
                .filter(|scope| Arc::ptr_eq(&scope.activity, &eviction.activity))
            else {
                return Ok(());
            };
            eviction.clear_on_drop = false;
            ClaimEnd::start(self, eviction.key.clone(), scope)
        };
        let ends = vec![ScopeEnd::new(&end.reference, end.epoch)];
        let reply =
            retry_busy_scope_call(|| self.handle.scope_apply(generation, vec![], ends.clone()))
                .await
                .map_err(|error| error.to_string())?;
        if reply.end_results.len() != 1 {
            return Err("claim eviction end was not acknowledged".into());
        }
        end.acknowledged = true;
        Ok(())
    }

    fn spawn_eviction(self: &Arc<Self>, eviction: ClaimEviction) {
        let scopes = Arc::clone(self);
        let victim = eviction.key.0;
        tokio::spawn(async move {
            let finished = tokio::select! {
                biased;
                () = scopes.shutdown.cancelled() => None,
                outcome = scopes.finish_eviction(eviction) => Some(outcome),
            };
            let succeeded = match finished {
                Some(Ok(())) => true,
                Some(Err(error)) => {
                    tracing::warn!(target: "runtime", %error, "federated claim eviction did not finish");
                    false
                }
                None => false,
            };
            if let Ok(mut state) = scopes.lock_state() {
                if let Some(slot) = state
                    .evictions
                    .iter_mut()
                    .find(|slot| slot.victim.0 == victim && slot.completed.is_none())
                {
                    slot.completed = Some(succeeded);
                }
            }
            scopes.route_changed.notify_waiters();
        });
    }

    /// Reserve an already-started eviction before choosing another victim.
    /// Only a live waiter can reserve a slot, so a dropped caller neither
    /// cancels the end nor keeps another call from claiming the slot.
    fn plan_claim_slot<'a>(
        &'a self,
        state: &mut ScopeState,
        peer: PublicKey,
        max_claims: usize,
        controlled: bool,
        waiter: &Arc<PlacementWaiter>,
    ) -> Result<Option<Placement<'a>>, &'static str> {
        if max_claims == 0 || self.shutdown.is_cancelled() {
            return Err("fed_busy");
        }
        let owner = Arc::downgrade(waiter);
        state
            .evictions
            .retain(|slot| slot.completed.is_none() || slot.waiter.strong_count() > 0);
        let owned = state
            .evictions
            .iter()
            .position(|slot| slot.waiter.ptr_eq(&owner));
        // This call's own eviction is still running. Room may have been
        // freed elsewhere meanwhile (an uncertain claim cleaned up, another
        // claim ended), so the budget is checked again below, not assumed.
        let mut own_running = false;
        if let Some(index) = owned {
            match state.evictions[index].completed {
                None => own_running = true,
                Some(false) => {
                    state.evictions.swap_remove(index);
                    return Err("fed_busy");
                }
                Some(true) => {}
            }
        }
        // The end settles under the state lock before the task reports its
        // completion. Preserve the reservation across those two lock holds.
        let reserved = |slot: &&EvictionSlot| {
            !slot.waiter.ptr_eq(&owner)
                && (slot.completed == Some(true)
                    || (slot.completed.is_none()
                        && !state.claims.contains_key(&slot.victim)
                        && !state.uncertain_claims.contains_key(&slot.victim)))
        };
        let peer_full = state.peer_claim_count(peer)
            + state
                .evictions
                .iter()
                .filter(reserved)
                .filter(|slot| slot.requester == peer)
                .count()
            >= max_claims;
        let stack_full = state.bases.len()
            + state.live_claim_count()
            + state.evictions.iter().filter(reserved).count()
            >= 2048;
        // Another peer's eviction only frees room under the stack cap. A peer
        // at its own cap needs one of its own claims to end, which frees room
        // under both caps, so it never waits for another peer's eviction.
        let peer_at_cap = state.peer_claim_count(peer) >= max_claims;
        if !peer_full && !stack_full {
            if controlled {
                if let Some(index) = owned {
                    if own_running {
                        // Room was found without this eviction. It keeps
                        // running, unowned, for the next call that needs it.
                        state.evictions[index].waiter = Weak::new();
                    } else {
                        state.evictions.swap_remove(index);
                    }
                }
            }
            return Ok(None);
        }
        if own_running {
            return Ok(Some(Placement::Wait));
        }
        if let Some(index) = owned {
            // A lowered cap can require more than one end before creation.
            state.evictions.swap_remove(index);
        }
        if let Some(slot) = state.evictions.iter_mut().find(|slot| {
            slot.completed.is_none()
                && slot.waiter.strong_count() == 0
                && (!peer_full || slot.victim.0 == peer)
        }) {
            slot.waiter = owner;
            slot.requester = peer;
            waiter.booked.store(true, Ordering::Relaxed);
            return Ok(Some(Placement::Wait));
        }
        if stack_full
            && !peer_at_cap
            && state
                .evictions
                .iter()
                .any(|slot| slot.completed.is_none() && slot.waiter.strong_count() == 0)
        {
            return Ok(Some(Placement::Wait));
        }
        // A finished slot reserved by another call may be what makes the
        // budget appear full. Let that call place or drop instead of closing
        // another route to make room we already have.
        if !peer_at_cap
            && (peer_full || (stack_full && state.bases.len() + state.live_claim_count() < 2048))
        {
            return Ok(Some(Placement::Wait));
        }
        let Some(victim) = state.idle_claim_victim(peer, peer_full) else {
            return if state
                .evictions
                .iter()
                .any(|slot| slot.completed.is_none() && (!peer_full || slot.victim.0 == peer))
            {
                Ok(Some(Placement::Wait))
            } else {
                Err("fed_busy")
            };
        };
        let eviction = self
            .begin_eviction(state, &victim)
            .map_err(|_| "fed_busy")?;
        state.evictions.push(EvictionSlot {
            victim,
            requester: peer,
            waiter: owner,
            completed: None,
        });
        waiter.booked.store(true, Ordering::Relaxed);
        Ok(Some(Placement::Evict(eviction)))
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
        self.release_expired_routes(state);
        if closed || state.routes.len() != before {
            self.route_changed.notify_waiters();
        }
        Ok(())
    }

    fn close_idle_routes(&self, state: &mut ScopeState) -> Result<(), String> {
        self.close_matching_routes(state, |route| {
            route.activity.pins.load(Ordering::SeqCst) == 0
                && route.activity.last_used().elapsed() >= Duration::from_secs(60)
        })
    }

    /// Forget `key`'s build-class record when no route opened under the key
    /// is still counted (open, or closed but inside its provider grace): the
    /// last call using the key ended without binding a route.
    pub(crate) fn forget_unbound_build_class(&self, key: &crate::subc::RouteBuildClassKey) {
        let Ok(state) = self.lock_state() else {
            return;
        };
        if state.routes.iter().any(|route| {
            key.matches_provider(
                &route.module,
                route.surface,
                &route.identity,
                route.selector.as_ref(),
            )
        }) {
            return;
        }
        if let Some(dispatch) = self.dispatch.upgrade() {
            dispatch
                .forget_expired_route_build_classes(HashSet::from([key.clone()]), &HashSet::new());
        }
    }

    fn release_expired_routes(&self, state: &mut ScopeState) {
        let now = tokio::time::Instant::now();
        let expired = |route: &ClaimRoute| {
            route
                .close_time()
                .is_some_and(|at| release_after_close(now, at))
        };
        let keys: HashSet<_> = state
            .routes
            .iter()
            .filter(|route| expired(route))
            .map(ClaimRoute::build_class_key)
            .collect();
        if keys.is_empty() {
            return;
        }
        let closing = self
            .dispatch
            .upgrade()
            .map(|dispatch| {
                let retained = state
                    .routes
                    .iter()
                    .filter(|route| !expired(route))
                    .map(ClaimRoute::build_class_key)
                    .collect();
                dispatch.forget_expired_route_build_classes(keys, &retained)
            })
            .unwrap_or_default();
        state.routes.retain_mut(|route| {
            if !expired(route) {
                return true;
            }
            if !closing.is_empty() {
                if let Some(task) = closing.get(&route.build_class_key()) {
                    route.close_task = Some(Arc::clone(task));
                    return true;
                }
            }
            false
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_claim(
        self: &Arc<Self>,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        identity: subc_protocol::BindIdentity,
        claim: Option<&serde_json::Value>,
        origin: Option<&serde_json::Value>,
        max_claims: usize,
        module_window: usize,
        target_pin: Option<&subc_control::RouteTargetPin>,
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
            target_pin,
            false,
        )
        .await
    }

    pub(crate) async fn prepare_watch(
        &self,
        peer: PublicKey,
        module: &str,
        identity: subc_protocol::BindIdentity,
        target_pin: Option<&subc_control::RouteTargetPin>,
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
                    target_pin,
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
        self: &Arc<Self>,
        peer: PublicKey,
        module: &str,
        surface: CallSurfaceKind,
        identity: subc_protocol::BindIdentity,
        claim: Option<&serde_json::Value>,
        origin: Option<&serde_json::Value>,
        max_claims: usize,
        _module_window: usize,
        target_pin: Option<&subc_control::RouteTargetPin>,
        watch: bool,
    ) -> Result<crate::forwarder::PreparedDispatch, &'static str> {
        let claim = claim
            .map(crate::claims::Claim::parse)
            .transpose()
            .map_err(|_| "fed_bad_call")?;
        let origin = origin
            .map(crate::claims::Origin::parse)
            .transpose()
            .map_err(|_| "fed_bad_call")?;
        let registration = self.provider_registration(module)?;
        let declares = registration
            .as_ref()
            .is_some_and(|entry| entry.declares_federated);
        if claim.as_ref().is_some_and(|claim| claim.requires_support()) && !declares {
            return Err("fed_claim_unsupported");
        }
        if !declares {
            // Providers without scope-federated/v1 cannot receive attribution.
            return Ok(crate::forwarder::PreparedDispatch {
                provider_registration: Some(registration),
                ..Default::default()
            });
        }
        let selector = self
            .base_selector(peer, module, false)
            .await
            .map_err(|_| "fed_busy")?
            .ok_or("fed_busy")?;
        let base_selector = selector;
        let key = if claim.is_none() && origin.is_none() {
            None
        } else {
            let identity = crate::claims::replay_identity(
                claim.as_ref().map(crate::claims::Claim::canonical_value),
                origin.as_ref().map(crate::claims::Origin::wire).as_ref(),
            )
            .expect("attribution is present")
            .to_string();
            Some((peer, identity))
        };
        // Placement plans under the state lock alone. A plan that needs a
        // daemon call takes `control` and plans again, so it works from state
        // no other change can replace before its reply is committed.
        let mut order: Option<tokio::sync::MutexGuard<'_, ()>> = None;
        // Pins a just-created claim until the next plan pins it for the call,
        // so no eviction can pick it in between.
        let mut bridge: Option<ClaimLease> = None;
        let waiter = Arc::new(PlacementWaiter {
            booked: Default::default(),
            changed: Arc::clone(&self.route_changed),
        });
        let (selector, mut lease) = loop {
            let changed = self.route_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if waiter.booked.load(Ordering::Relaxed) {
                let owner = Arc::downgrade(&waiter);
                let failed = self
                    .lock_state()
                    .map_err(|_| "fed_busy")?
                    .evictions
                    .iter()
                    .any(|slot| slot.waiter.ptr_eq(&owner) && slot.completed == Some(false));
                // Report the failed end to the call waiting for it; a later
                // placement or reconcile can retry cleanup. While the end is
                // still running, clean up and plan again like any other
                // pass: room may have appeared elsewhere.
                if failed {
                    return Err("fed_busy");
                }
            }
            let now = tokio::time::Instant::now();
            match &order {
                Some(order) => self.cleanup_uncertain_claims(order).await,
                // Best effort: a change already in flight must not hold this
                // call; the next caller, or a reconcile, retries the cleanup.
                None => {
                    if let Ok(order) = self.control.try_lock() {
                        self.cleanup_uncertain_claims(&order).await;
                    }
                }
            }
            let plan = {
                let mut state = self.lock_state().map_err(|_| "fed_busy")?;
                self.plan_placement(
                    &mut state,
                    PlacementRequest {
                        peer,
                        module,
                        key: key.as_ref(),
                        claim: claim.as_ref(),
                        origin: origin.as_ref(),
                        base_selector: &base_selector,
                        max_claims,
                        waiter: &waiter,
                        controlled: order.is_some(),
                        now,
                    },
                )?
            };
            // The plan pinned the claim it chose, so the bridge can go.
            drop(bridge.take());
            match plan {
                Placement::Ready(selector, lease) => break (selector, lease),
                Placement::Wait => {
                    // The change this call waits for needs `control`.
                    order = None;
                    changed.await;
                }
                Placement::NeedControl => order = Some(self.control.lock().await),
                Placement::Evict(eviction) => {
                    order = None;
                    self.spawn_eviction(eviction);
                    changed.await;
                }
                Placement::Create { key, record, marks } => {
                    let held = order.as_ref().expect("creation is planned under control");
                    // Plan again with `control` still held: the new claim
                    // needs this call's provider as a carrier.
                    bridge = Some(self.create_claim(held, &key, record, now, marks).await?);
                }
                Placement::Update {
                    key,
                    record,
                    lease,
                    marks,
                    planned,
                } => {
                    let held = order
                        .as_ref()
                        .expect("a claim update is planned under control");
                    break self
                        .update_claim(held, &key, record, lease, marks, planned)
                        .await?;
                }
            }
        };
        drop(bridge);
        drop(order);
        if let Some(key) = &key {
            self.start_label_refresh(key);
        }
        loop {
            let notify = Arc::clone(&self.route_changed);
            let changed = notify.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = {
                let mut state = self.lock_state().map_err(|_| "fed_busy")?;
                if state.selector_applying(peer, &selector) {
                    RouteWait::default()
                } else if !state.selector_current(peer, &selector) {
                    return Err("fed_busy");
                } else {
                    match self.try_reserve_route(
                        &mut state,
                        peer,
                        module,
                        surface,
                        &identity,
                        Some(&selector),
                        target_pin,
                        watch,
                    )? {
                        RouteReservation::Ready(activity) => {
                            activity.pins.fetch_add(1, Ordering::SeqCst);
                            lease.0.push(activity);
                            break;
                        }
                        RouteReservation::Wait(wait) => wait,
                    }
                }
            };
            wait.wait(changed).await;
        }
        Ok(crate::forwarder::PreparedDispatch {
            selector: Some(selector),
            provider_registration: Some(registration),
            _lease: Some(Arc::new(lease)),
            ..Default::default()
        })
    }

    /// One placement step for a call: what it binds to, or what must happen
    /// first. Runs under the state lock and never waits.
    fn plan_placement<'a>(
        &'a self,
        state: &mut ScopeState,
        request: PlacementRequest<'_>,
    ) -> Result<Placement<'a>, &'static str> {
        let PlacementRequest {
            peer,
            module,
            key,
            claim,
            origin,
            base_selector,
            max_claims,
            waiter,
            controlled,
            now,
        } = request;
        if state.applying_peers.contains(&peer) {
            return Ok(Placement::Wait);
        }
        if state.bases.get(&peer).is_none_or(|base| {
            !base.trusted
                || base.record.scope_ref != base_selector.scope_ref
                || Some(base.record.scope_epoch) != base_selector.scope_epoch
        }) {
            return Err("fed_busy");
        }
        self.close_matching_routes(state, |route| {
            route.activity.pins.load(Ordering::SeqCst) == 0
                && now.saturating_duration_since(route.activity.last_used())
                    >= Duration::from_secs(60)
        })
        .map_err(|_| "fed_busy")?;
        let Some(key) = key else {
            return Ok(Placement::Ready(
                base_selector.clone(),
                ClaimLease(Vec::new(), Arc::clone(&self.route_changed)),
            ));
        };
        if state.applying_claims.contains(key)
            || state
                .claims
                .get(key)
                .is_some_and(|scope| scope.activity.is_ending())
        {
            // A daemon call is creating or changing this claim, or an
            // eviction is ending it. Once that finishes (or gives up), the
            // next pass creates or reuses the claim.
            return Ok(Placement::Wait);
        }
        if state
            .needs_claim_creation(key, now)
            .map_err(|_| "fed_busy")?
        {
            if let Some(plan) = self.plan_claim_slot(state, peer, max_claims, controlled, waiter)? {
                return Ok(plan);
            }
            if !controlled {
                return Ok(Placement::NeedControl);
            }
            let base = state.bases.get(&peer).ok_or("fed_busy")?;
            let mut attributes = base
                .record
                .attributes
                .federated
                .clone()
                .expect("base facts")
                .with_remote_claim(claim.map(crate::claims::Claim::remote_claim))
                .with_origin_principal(origin.map(|origin| origin.principal.clone()))
                .with_project(origin.and_then(|origin| origin.project.clone()));
            // Every claim scope, whatever its attribution, requires a stamp.
            // A route opened under it to a target that does not declare
            // scope-federated/v1 (a replacement registration, say) is then
            // refused by the daemon at route open, before anything is sent,
            // instead of running the call without the facts it carries.
            attributes.stamp_required = true;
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
            state.revision += 1;
            state
                .claim_creations
                .push_back((tokio::time::Instant::now(), peer));
            let marks = ApplyingMarks::new(self, state, vec![], vec![key.clone()]);
            return Ok(Placement::Create {
                key: key.clone(),
                record,
                marks,
            });
        }
        let principal = self
            .providers
            .read()
            .map_err(|_| "fed_busy")?
            .get(module)
            .and_then(|entry| entry.principal.clone())
            .ok_or("fed_busy")?;
        let scope = state.claims.get(key).ok_or("fed_busy")?;
        let carried = scope
            .record
            .carriers
            .iter()
            .any(|carrier| carrier.principal == principal);
        let updated_names = claim.and_then(|incoming| {
            let stored = scope
                .record
                .attributes
                .federated
                .as_ref()?
                .remote_claim
                .as_ref()?;
            if scope.label_unknown {
                incoming.display_names_over(stored)
            } else {
                incoming.refreshed_display_names(stored)
            }
        });
        if !carried && !controlled {
            return Ok(Placement::NeedControl);
        }
        // Pin the claim before any wait or daemon call releases the state
        // lock, so it cannot be picked for eviction meanwhile.
        *scope
            .activity
            .used
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = now;
        scope.activity.pins.fetch_add(1, Ordering::SeqCst);
        let lease = ClaimLease(
            vec![Arc::clone(&scope.activity)],
            Arc::clone(&self.route_changed),
        );
        if carried {
            let selector = ScopeSelector::new(
                self.owner.clone(),
                &scope.record.scope_ref,
                Some(scope.record.scope_epoch),
            );
            // A new label never holds the call: it is queued for a
            // background refresh, which the caller starts.
            if let Some(label) = updated_names {
                state
                    .label_refreshes
                    .entry(key.clone())
                    .and_modify(|refresh| refresh.label = label.clone())
                    .or_insert(LabelRefresh {
                        label,
                        running: false,
                    });
            }
            return Ok(Placement::Ready(selector, lease));
        }
        let mut record = scope.record.clone();
        if !carried {
            record
                .carriers
                .push(ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])));
        }
        if let Some(remote_claim) = updated_names {
            // The peer name and pairing identity stay fixed for this epoch.
            record
                .attributes
                .federated
                .as_mut()
                .expect("claim attributes")
                .remote_claim = Some(remote_claim);
        }
        let marks = ApplyingMarks::new(self, state, vec![], vec![key.clone()]);
        Ok(Placement::Update {
            key: key.clone(),
            record,
            lease,
            marks,
            planned: state.revision,
        })
    }

    /// Send a planned claim creation and commit its reply. The new claim is
    /// returned pinned, so no eviction picks it before the caller plans its
    /// carrier. `order` is held from planning on.
    async fn create_claim(
        &self,
        order: &tokio::sync::MutexGuard<'_, ()>,
        key: &(PublicKey, String),
        record: ScopeRecord,
        now: tokio::time::Instant,
        marks: ApplyingMarks<'_>,
    ) -> Result<ClaimLease, &'static str> {
        let reply = match self
            .apply_scopes_held(order, vec![record.clone()], vec![])
            .await
        {
            Ok(reply) => reply,
            Err(error) => {
                tracing::warn!(target:"runtime",%error,"claim creation was not acknowledged");
                self.cleanup_uncertain_claims(order).await;
                return Err("fed_busy");
            }
        };
        if reply.results.len() != 1
            || reply.results[0].scope_ref != record.scope_ref
            || reply.results[0].scope_epoch != record.scope_epoch
        {
            self.cleanup_uncertain_claims(order).await;
            return Err("fed_busy");
        }
        let mut state = self.lock_state().map_err(|_| "fed_busy")?;
        state.uncertain_claims.remove(key);
        state.revision += 1;
        if reply.results[0].outcome == ScopeRecordOutcome::Refused {
            return Err("fed_busy");
        }
        let activity = ClaimActivity::new(now);
        activity.pins.fetch_add(1, Ordering::SeqCst);
        state.claims.insert(
            key.clone(),
            ClaimScope {
                record,
                activity: Arc::clone(&activity),
                label_unknown: false,
            },
        );
        drop(state);
        drop(marks);
        Ok(ClaimLease(vec![activity], Arc::clone(&self.route_changed)))
    }

    /// Start the background refresh of `key`'s queued display label, unless
    /// none is queued or one is already running.
    fn start_label_refresh(self: &Arc<Self>, key: &(PublicKey, String)) {
        let Ok(mut state) = self.lock_state() else {
            return;
        };
        let Some(refresh) = state.label_refreshes.get_mut(key) else {
            return;
        };
        if std::mem::replace(&mut refresh.running, true) {
            return;
        }
        drop(state);
        let scopes = Arc::clone(self);
        let key = key.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = scopes.shutdown.cancelled() => {}
                () = scopes.refresh_claim_label(&key) => {}
            }
        });
    }

    /// Apply queued display labels to `key`'s claim at its current epoch,
    /// one at a time, until none is left. Only `agent_name` and `flow_name`
    /// change, so open routes and calls on the claim go on meanwhile; the
    /// claim is not marked applying. A label whose outcome is unknown is
    /// left marked unknown on the claim for the next call to apply again.
    async fn refresh_claim_label(&self, key: &(PublicKey, String)) {
        loop {
            let order = self.control.lock().await;
            let planned = {
                let Ok(mut state) = self.lock_state() else {
                    return;
                };
                let Some(label) = state.label_refreshes.get(key).map(|r| r.label.clone()) else {
                    return;
                };
                let current = state
                    .claims
                    .get(key)
                    .filter(|scope| !scope.activity.is_ending())
                    .and_then(|scope| {
                        let stored = scope.record.attributes.federated.as_ref()?;
                        (scope.label_unknown || stored.remote_claim.as_ref() != Some(&label))
                            .then(|| (scope.record.clone(), Arc::clone(&scope.activity)))
                    });
                let Some((mut record, activity)) = current else {
                    state.label_refreshes.remove(key);
                    return;
                };
                record
                    .attributes
                    .federated
                    .as_mut()
                    .expect("claim attributes")
                    .remote_claim = Some(label.clone());
                (record, label, activity, state.revision)
            };
            let (record, label, activity, revision) = planned;
            let reply = self
                .apply_scopes_held(&order, vec![record.clone()], vec![])
                .await;
            let Ok(mut state) = self.lock_state() else {
                return;
            };
            let owned = state
                .claims
                .get(key)
                .is_some_and(|scope| Arc::ptr_eq(&scope.activity, &activity));
            match &reply {
                Ok(reply)
                    if reply.results.len() == 1
                        && reply.results[0].scope_ref == record.scope_ref
                        && reply.results[0].scope_epoch == record.scope_epoch =>
                {
                    if reply.results[0].outcome == ScopeRecordOutcome::Refused {
                        // Nothing changed at the daemon.
                    } else if owned && state.revision == revision {
                        let scope = state.claims.get_mut(key).expect("owned claim");
                        scope.record = record;
                        scope.label_unknown = false;
                        state.revision += 1;
                    } else {
                        mark_label_unknown(&mut state, key, &record);
                    }
                }
                _ => {
                    tracing::warn!(target: "runtime", "claim label refresh outcome is unknown; the next label is applied again");
                    mark_label_unknown(&mut state, key, &record);
                }
            }
            // A newer label queued meanwhile gets another pass; otherwise
            // this refresh is done, applied or not.
            if state
                .label_refreshes
                .get(key)
                .is_none_or(|refresh| refresh.label == label)
            {
                state.label_refreshes.remove(key);
                return;
            }
            drop(state);
            drop(order);
        }
    }

    /// Send a planned update for a pinned claim and commit it, unless
    /// the scope state changed since the plan. `order` is held from planning
    /// on.
    async fn update_claim(
        &self,
        order: &tokio::sync::MutexGuard<'_, ()>,
        key: &(PublicKey, String),
        record: ScopeRecord,
        lease: ClaimLease,
        marks: ApplyingMarks<'_>,
        planned: u64,
    ) -> Result<(ScopeSelector, ClaimLease), &'static str> {
        let reply = self
            .apply_scopes_held(order, vec![record.clone()], vec![])
            .await;
        let applied = match &reply {
            Ok(reply)
                if reply.results.len() == 1
                    && reply.results[0].scope_ref == record.scope_ref
                    && reply.results[0].scope_epoch == record.scope_epoch =>
            {
                if reply.results[0].outcome == ScopeRecordOutcome::Refused {
                    return Err("fed_busy");
                }
                true
            }
            _ => false,
        };
        let mut state = self.lock_state().map_err(|_| "fed_busy")?;
        if !applied || state.revision != planned {
            mark_label_unknown(&mut state, key, &record);
            return Err("fed_busy");
        }
        let scope = state.claims.get_mut(key).ok_or("fed_busy")?;
        let selector = ScopeSelector::new(
            self.owner.clone(),
            &record.scope_ref,
            Some(record.scope_epoch),
        );
        scope.record = record;
        scope.label_unknown = false;
        state.revision += 1;
        drop(state);
        drop(marks);
        Ok((selector, lease))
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
        target_pin: Option<&subc_control::RouteTargetPin>,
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
                    && route.target_pin.as_ref() == target_pin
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
                && route.target_pin.as_ref() == target_pin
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
                        route.target_pin.clone(),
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
                            && route.target_pin == victim.6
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
                target_pin: target_pin.cloned(),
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
        #[cfg(test)]
        if self.fail_next_generation.swap(false, Ordering::SeqCst) {
            return Err("test failed the scope generation".into());
        }
        let store = Arc::clone(&self.store);
        crate::blocking::run_blocking("federated scope generation", move || {
            store.next_catalog_generation()
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
    }

    /// Bring the daemon's federated base scopes in line with the roster.
    /// Holds `control` throughout, so no other scope change interleaves.
    async fn reconcile(
        &self,
        runtime: &RendezvousRuntime,
        profile: Option<&Profile>,
        full: bool,
    ) -> Result<(), String> {
        let order = self.control.lock().await;
        let Some(marks) = self.reconcile_pass(&order, runtime, profile, full).await? else {
            return Ok(());
        };
        // An eviction whose route close hangs gives its claim up without
        // `control`, because it must not wait for a daemon call. So the pass
        // starts over with the state as it is now. The daemon already has the
        // new scope epochs, and `state` still has the old ones: a call from one
        // of these peers would name an epoch that is over. Keeping the marks
        // makes such calls wait until the second pass is done.
        let overtaken = self.reconcile_pass(&order, runtime, profile, full).await?;
        drop(marks);
        match overtaken {
            None => Ok(()),
            Some(_) => Err("federated scope state changed during reconciliation".into()),
        }
    }

    /// One pass of [`Self::reconcile`]. The state lock is taken only for
    /// bookkeeping between awaits. If the state changed meanwhile, the pass
    /// commits nothing and returns its marks.
    async fn reconcile_pass(
        &self,
        order: &tokio::sync::MutexGuard<'_, ()>,
        runtime: &RendezvousRuntime,
        profile: Option<&Profile>,
        full: bool,
    ) -> Result<Option<ApplyingMarks<'_>>, String> {
        self.cleanup_uncertain_claims(order).await;
        let names = {
            let mut state = self.lock_state()?;
            self.close_idle_routes(&mut state)?;
            if let Some(profile) = profile {
                state.names = profile
                    .peers
                    .iter()
                    .map(|peer| (peer.public_key, peer.name.clone()))
                    .collect();
            }
            state.names.clone()
        };
        let reader = runtime.clone();
        #[cfg(test)]
        self.roster_reads.fetch_add(1, Ordering::SeqCst);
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
        // Peers whose facts changed, with the facts their new epoch is keyed
        // by. Epochs are read from the store after the state lock is released.
        let mut changed = Vec::new();
        {
            let mut state = self.lock_state()?;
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
                if let (Some(old_name), Some(admission)) = (old_name, peer.admission.take()) {
                    if old_name != peer.attributes.peer_name {
                        let first_pause = !state.renames.contains_key(&peer.key);
                        let pause = state
                            .renames
                            .entry(peer.key)
                            .or_insert_with(|| RenamePause::start(admission));
                        if !pause.quiescent() {
                            if first_pause {
                                tracing::info!(target: "runtime", peer_id = %peer.key.fingerprint(),
                                    old_name = %old_name, new_name = %peer.attributes.peer_name,
                                    "deferring federated scope rename until admitted calls drain");
                            }
                            // The roster poll retries this peer after its
                            // admitted work drains. Other peers' revocations
                            // must not wait.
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
                let facts = scope_facts(&peer.attributes, peer.trusted)?;
                changed.push((peer, facts));
            }
        }
        for (peer, facts) in changed {
            let store = Arc::clone(&self.store);
            let key = peer.key;
            let epoch = crate::blocking::run_blocking("federated scope epoch", move || {
                store.federated_scope_epoch(key, &facts)
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
            let mut record = base_record(peer.attributes, epoch);
            // `control` is held, so the previous base is the one planned from.
            if let Some(previous) = self
                .lock_state()?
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
        self.fit_base_budget(order, &mut bases).await?;
        let (mut upsert, end, mut retired, marks, planned) = {
            let mut state = self.lock_state()?;
            let changed_peers: Vec<PublicKey> = bases
                .iter()
                .filter(|(key, base)| {
                    full || state
                        .bases
                        .get(key)
                        .is_none_or(|previous| previous.record != base.record)
                })
                .map(|(key, _)| *key)
                .collect();
            let upsert: Vec<_> = changed_peers
                .iter()
                .map(|key| bases[key].record.clone())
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
            let retired: HashSet<_> = state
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
                    .map(|(_, scope)| {
                        ScopeEnd::new(&scope.record.scope_ref, scope.record.scope_epoch)
                    }),
            );
            end.extend(
                state
                    .uncertain_claims
                    .iter()
                    .filter(|((peer, _), _)| retired.contains(peer))
                    .map(|(_, record)| ScopeEnd::new(&record.scope_ref, record.scope_epoch)),
            );
            // Calls for every peer this change touches wait until its reply
            // is committed; a full sync touches every peer.
            let mut marked: HashSet<PublicKey> = retired.clone();
            marked.extend(changed_peers);
            if full {
                marked.extend(state.bases.keys().copied());
            }
            let marks = ApplyingMarks::new(self, &mut state, marked.into_iter().collect(), vec![]);
            let planned = state.revision;
            (upsert, end, retired, marks, planned)
        };
        let mut results = if full {
            self.sync_scopes_held(order, upsert.clone()).await?.results
        } else if !upsert.is_empty() || !end.is_empty() {
            let reply = self
                .apply_scopes_held(order, upsert.clone(), end.clone())
                .await?;
            if reply.end_results.len() != end.len() {
                return Err("scope reply did not account for every federated end".into());
            }
            reply.results
        } else {
            vec![]
        };
        self.retry_refused_epochs(order, &mut bases, &mut upsert, &mut results)
            .await?;
        let refused_ends = {
            let mut state = self.lock_state()?;
            let mut refused_ends =
                isolate_refused_records(&mut state, &mut bases, &upsert, &results)?;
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
            }
            refused_ends
        };
        if !refused_ends.is_empty() {
            let reply = self
                .apply_scopes_held(order, vec![], refused_ends.clone())
                .await?;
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
            tracing::info!(target: "runtime", peer_id = %facts.peer_fingerprint,
                scope_ref = %record.scope_ref, epoch = record.scope_epoch,
                peer_class = ?facts.peer_class, name = %facts.peer_name,
                "applied federated base scope");
        }
        waiting.retain(|key| bases.contains_key(key));
        let mut state = self.lock_state()?;
        if state.revision != planned {
            return Ok(Some(marks));
        }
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
        state.revision += 1;
        state.renames.retain(|key, _| waiting.contains(key));
        self.forget_ended_route_classes(&state);
        drop(state);
        // Clearing the marks wakes every waiting call.
        drop(marks);
        Ok(None)
    }

    /// Send each record that was refused only for its epoch once more, with a
    /// later one, and put the new record and its result in the place of the old
    /// ones. A successful one replaces whatever the daemon still held.
    async fn retry_refused_epochs(
        &self,
        order: &tokio::sync::MutexGuard<'_, ()>,
        bases: &mut HashMap<PublicKey, BaseScope>,
        upsert: &mut [ScopeRecord],
        results: &mut [ScopeRecordResult],
    ) -> Result<(), String> {
        check_results(results, upsert.len())?;
        let mut refused = Vec::new();
        for (index, (record, result)) in upsert.iter_mut().zip(results.iter()).enumerate() {
            if !refused_for_its_epoch(result)
                || result.scope_ref != record.scope_ref
                || result.scope_epoch != record.scope_epoch
            {
                continue;
            }
            let (key, base) = bases
                .iter_mut()
                .find(|(_, base)| base.record.scope_ref == record.scope_ref)
                .ok_or("federated scope reply had no peer")?;
            let attributes = base.record.attributes.federated.as_ref();
            let facts = scope_facts(attributes.expect("base attributes"), base.trusted)?;
            let (store, key) = (Arc::clone(&self.store), *key);
            let epoch = crate::blocking::run_blocking("federated scope epoch", move || {
                store.federated_scope_epoch_after_refusal(key, &facts)
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
            tracing::info!(target: "runtime", peer_id = %key.fingerprint(),
                refused = record.scope_epoch, epoch,
                "the daemon knows a later epoch of a federated scope; trying a higher one");
            base.record.scope_epoch = epoch;
            *record = base.record.clone();
            refused.push(index);
        }
        if refused.is_empty() {
            return Ok(());
        }
        let records = refused.iter().map(|&index| upsert[index].clone()).collect();
        let reply = self.apply_scopes_held(order, records, vec![]).await?;
        check_results(&reply.results, refused.len())?;
        for (index, result) in refused.into_iter().zip(reply.results) {
            results[index] = result;
        }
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
            .filter(|entry| entry.declares_federated)
            .map(|entry| entry.principal.clone());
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
        // Checks plan under the state lock alone. Installing a carrier needs a
        // daemon call: it takes `control` and checks again, so it works from
        // state no other change can replace before its reply is committed.
        let mut order: Option<tokio::sync::MutexGuard<'_, ()>> = None;
        loop {
            let changed = self.route_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (base, marks, planned) = {
                let mut state = self.lock_state()?;
                if state.applying_peers.contains(&peer) {
                    // A daemon call is changing this peer's base scope.
                    (None, None, 0)
                } else {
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
                        return Err(
                            "peer verification is unavailable for federated dispatch".into()
                        );
                    }
                    if facts.peer_class != federated_class(current.device_class)
                        || facts.peer_class != federated_class(durable.entry.device_class)
                        || facts.pairing_id
                            != format!("{}:{}", self.store.incarnation(), durable.ceremony_counter)
                    {
                        return Err(
                            "peer pairing is awaiting federated scope reconciliation".into()
                        );
                    }
                    let needs_carrier = principal.as_ref().is_some_and(|principal| {
                        install_carrier
                            && !base
                                .record
                                .carriers
                                .iter()
                                .any(|carrier| &carrier.principal == principal)
                    });
                    if !needs_carrier {
                        return Ok(Some(ScopeSelector::new(
                            self.owner.clone(),
                            &base.record.scope_ref,
                            Some(base.record.scope_epoch),
                        )));
                    }
                    if order.is_none() {
                        (Some(base), None, 0)
                    } else {
                        let marks = ApplyingMarks::new(self, &mut state, vec![peer], vec![]);
                        let planned = state.revision;
                        (Some(base), Some(marks), planned)
                    }
                }
            };
            let Some(base) = base else {
                // The change this call waits for needs `control`.
                order = None;
                changed.await;
                continue;
            };
            let Some(marks) = marks else {
                order = Some(self.control.lock().await);
                continue;
            };
            let held = order.as_ref().expect("a carrier is planned under control");
            let principal = principal.clone().expect("a carrier names its provider");
            return self
                .install_base_carrier(held, peer, base, principal, marks, planned)
                .await;
        }
    }

    /// Add `principal` as a carrier of the peer's base scope. A refused
    /// carrier retires the peer: its base and claims are ended and its routes
    /// closed. `order` is held from planning on, and `marks` keep the peer's
    /// calls waiting until the reply is committed.
    async fn install_base_carrier(
        &self,
        order: &tokio::sync::MutexGuard<'_, ()>,
        peer: PublicKey,
        base: BaseScope,
        principal: Principal,
        marks: ApplyingMarks<'_>,
        planned: u64,
    ) -> Result<Option<ScopeSelector>, String> {
        let mut record = base.record.clone();
        record
            .carriers
            .push(ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])));
        let reply = self
            .apply_scopes_held(order, vec![record.clone()], vec![])
            .await?;
        check_results(&reply.results, 1)?;
        if reply.results[0].outcome == ScopeRecordOutcome::Refused {
            let reason = format!(
                "daemon refused carrier: {:?}: {:?}",
                reply.results[0].code, reply.results[0].message
            );
            let end = {
                let mut state = self.lock_state()?;
                if state.revision != planned {
                    return Err("federated scope state changed during a carrier change".into());
                }
                state.bases.remove(&peer);
                state.revision += 1;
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
                end
            };
            let ended = self.apply_scopes_held(order, vec![], end.clone()).await?;
            check_results(&ended.results, 0)?;
            if ended.end_results.len() != end.len() {
                return Err("scope reply did not account for refused carrier end".into());
            }
            let mut state = self.lock_state()?;
            state.claims.retain(|(key, _), _| *key != peer);
            state.uncertain_claims.retain(|(key, _), _| *key != peer);
            state.revision += 1;
            self.forget_ended_route_classes(&state);
            for route in &mut state.routes {
                if route.peer == peer && route.is_open() {
                    // As for a retired peer: the route keeps counting against
                    // the peer's and the process's routing-channel limits
                    // until the close returns and its grace passes.
                    if route.selector.is_none() {
                        self.start_owned_route_close(route)?;
                    }
                    route.closed_at = Some(tokio::time::Instant::now());
                }
            }
            drop(state);
            drop(marks);
            return Err(reason);
        }
        let mut state = self.lock_state()?;
        if state.revision != planned {
            return Err("federated scope state changed during a carrier change".into());
        }
        state
            .bases
            .get_mut(&peer)
            .ok_or("paired peer has no federated base scope")?
            .record = record;
        state.revision += 1;
        drop(state);
        drop(marks);
        Ok(Some(ScopeSelector::new(
            self.owner.clone(),
            &base.record.scope_ref,
            Some(base.record.scope_epoch),
        )))
    }
}

/// Record that `key`'s claim may now hold `attempted`'s display label at the
/// daemon though its stored record says otherwise.
fn mark_label_unknown(state: &mut ScopeState, key: &(PublicKey, String), attempted: &ScopeRecord) {
    let attempted = attempted
        .attributes
        .federated
        .as_ref()
        .and_then(|facts| facts.remote_claim.as_ref());
    if let Some(scope) = state.claims.get_mut(key) {
        let stored = scope
            .record
            .attributes
            .federated
            .as_ref()
            .and_then(|facts| facts.remote_claim.as_ref());
        if stored != attempted {
            scope.label_unknown = true;
        }
    }
}

fn release_after_close(now: tokio::time::Instant, closed_at: tokio::time::Instant) -> bool {
    // The daemon's LATE_MODULE_GOODBYE_DEADLINE (DEFAULT_DRAIN_TIMEOUT)
    // bounds delivery of GOODBYE to a provider with a full writer queue.
    now.saturating_duration_since(closed_at) >= PROVIDER_ROUTE_CLOSE_GRACE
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
