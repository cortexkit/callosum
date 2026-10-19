//! Serving-side admission for fed-wire subscriptions (`subscribe-v1`).
//!
//! A paired peer opens a subscription with a `subscribe` frame that names a
//! local module and one of its watch operations. This file decides, in a fixed
//! order, whether that subscription may start. When it may, the request goes to
//! the module as a held `SubcConsumer::subscribe` on its management surface,
//! and `open` is sent only once the module accepted it and the peer's authority
//! still allows it. Every refusal is answered with one `subscription_refused`
//! code, and nothing reaches the module for a refusal decided before dispatch.
//!
//! The limits are kept per peer fingerprint for the life of the process, so a
//! peer's concurrent sessions share them and a reconnect does not reset them:
//! at most `max_subscriptions` subscriptions (pending ones included), an
//! open-rate token bucket, and a cap on each (peer, module) watch route.
//!
//! A subscription holds no call slot, no deadline and no ledger row: it is not
//! a unary call, so none of the forwarder's call machinery is involved.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex as StdMutex, MutexGuard, Weak},
    time::{SystemTime, UNIX_EPOCH},
};

use fed_core::{
    catalog::WireConcurrency,
    frame::FedHeader,
    profile::Peer,
    session::{OutboundFrame, SessionHandle},
};
use subc_protocol::BindIdentity;
use tokio::{
    sync::{oneshot, watch, RwLock},
    time::Instant,
};

use crate::{
    forwarder::{ServingDrain, NEVER_FEDERATE_MANAGEMENT_OPERATIONS},
    runtime::{CatalogWatchValue, DispatchAuthoritySnapshot},
    store::{AuditEvent, FedStore},
    subc::ConsumerDispatchShared,
};

pub(crate) const FED_NOT_EXPOSED: &str = "fed_not_exposed";
pub(crate) const FED_TARGET_UNAVAILABLE: &str = "fed_target_unavailable";
pub(crate) const FED_UNKNOWN_MODULE: &str = "fed_unknown_module";
pub(crate) const FED_BAD_CALL: &str = "fed_bad_call";
pub(crate) const FED_SUBSCRIPTION_LIMIT: &str = "fed_subscription_limit";
pub(crate) const FED_CANCELLED: &str = "fed_cancelled";

/// End reasons this file produces itself.
pub(crate) const END_COMPLETED: &str = "completed";
pub(crate) const END_UNSUBSCRIBED: &str = "unsubscribed";
pub(crate) const END_MODULE_RESTARTED: &str = "module_restarted";

const DECISION_OPENED: &str = "subscription_opened";
const DECISION_ENDED: &str = "subscription_ended";
const DECISION_REFUSED: &str = "subscription_refused";

/// The open-rate bucket never holds fewer tokens than this, so a phone that
/// reopens all of its screens' subscriptions at once (it holds at most nine
/// per computer) is never throttled by its own reconnect.
pub(crate) const OPEN_RATE_MIN_BURST: u64 = 30;
/// Tokens returned to the bucket per second: 30 a minute.
pub(crate) const OPEN_RATE_PER_SECOND: f64 = 0.5;
/// Route credits left for anything else on a watch route. A module's window is
/// the number of requests in flight it accepts on one route, and every held
/// subscription takes one credit until it ends.
pub(crate) const WATCH_ROUTE_HEADROOM: u64 = 4;
/// Appended to the peer's configured bind-identity session to name its watch
/// route. The SDK keys a route on its bind identity, so this keeps held
/// subscriptions off the route the peer's forwarded calls use: held watches
/// can then never take the credits those calls need. The harness stays the
/// peer's `fed-<class>:<fingerprint>` stamp, so the module applies the same
/// device-class rules to both.
pub(crate) const WATCH_ROUTE_SESSION_SUFFIX: &str = "#fed-watch";

/// Requests a module accepts in flight on one route, by its declared
/// management concurrency: serial 1, module_managed 32, stateless_parallel
/// 1024. These are the subc flow-control windows the re-export comment in
/// `reexport.rs` (`management_provider_role`) refers to.
pub(crate) fn route_credit_window(concurrency: WireConcurrency) -> u64 {
    match concurrency {
        WireConcurrency::Serial => 1,
        WireConcurrency::ModuleManaged => 32,
        WireConcurrency::StatelessParallel => 1024,
    }
}

/// Most live subscriptions one (peer, module) watch route may hold.
pub(crate) fn watch_route_cap(max_subscriptions: u64, concurrency: WireConcurrency) -> u64 {
    max_subscriptions.min(route_credit_window(concurrency).saturating_sub(WATCH_ROUTE_HEADROOM))
}

fn open_rate_burst(max_subscriptions: u64) -> u64 {
    max_subscriptions.max(OPEN_RATE_MIN_BURST)
}

/// The params a subscribe with an empty fed body sends to the module.
const EMPTY_BODY_PARAMS: &[u8] = b"{}";

/// The module request for a subscription: `{"method":<op>,"params":<params>}`.
///
/// The method is always the exposure-checked header `op`, so nothing inside
/// the body can select another operation. An empty fed body is valid and
/// sends `{}` as params. A non-empty body is spliced in unchanged as params
/// and must be exactly one strict-JSON value; `None` refuses one that is not
/// JSON, has bytes after its value, repeats a member name, or nests deeper
/// than the strict-JSON limit once wrapped. The wrapped request itself is what
/// gets checked, so the bytes the module receives are the bytes that passed.
pub(crate) fn module_request(op: &str, body: &[u8]) -> Option<Vec<u8>> {
    let params = if body.is_empty() {
        EMPTY_BODY_PARAMS
    } else {
        // Exactly one value with nothing after it. The strict parse of the
        // wrapped request below cannot prove this alone: a body such as
        // `1,"x":2` would splice into a valid object with an extra member.
        serde_json::from_slice::<serde::de::IgnoredAny>(body).ok()?;
        body
    };
    let method = serde_json::to_vec(op).expect("an operation name serializes as a JSON string");
    let mut request = Vec::with_capacity(params.len() + method.len() + 24);
    request.extend_from_slice(b"{\"method\":");
    request.extend_from_slice(&method);
    request.extend_from_slice(b",\"params\":");
    request.extend_from_slice(params);
    request.push(b'}');
    fed_core::strict_json::parse(&request).ok()?;
    Some(request)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The peer's open-rate bucket. It runs on tokio's clock so paused-time tests
/// control it.
struct OpenRateBucket {
    tokens: f64,
    refilled_at: Instant,
}

impl OpenRateBucket {
    fn full(burst: u64, now: Instant) -> Self {
        Self {
            tokens: burst as f64,
            refilled_at: now,
        }
    }

    fn take(&mut self, burst: u64, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.refilled_at)
            .as_secs_f64();
        self.refilled_at = now;
        self.tokens = (self.tokens + elapsed * OPEN_RATE_PER_SECOND).min(burst as f64);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
struct PeerLimits {
    /// Created on the peer's first subscribe and never removed.
    bucket: Option<OpenRateBucket>,
    /// Pending and open subscriptions across all of the peer's sessions.
    live: u64,
    /// Open watch routes by module. An entry exists from the route's first
    /// admitted subscribe until the route is closed after its last one ended.
    routes: HashMap<String, WatchRouteState>,
}

struct WatchRouteState {
    live: u64,
    /// Opening a subscription takes it shared; closing the idle route takes it
    /// exclusively, so a close never tears down a subscription being opened.
    lock: Arc<RwLock<()>>,
}

/// Process-wide subscription limits, keyed by peer fingerprint.
#[derive(Default)]
pub(crate) struct SubscriptionLimits {
    peers: StdMutex<HashMap<String, PeerLimits>>,
}

impl SubscriptionLimits {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, PeerLimits>> {
        self.peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Take one open-rate token for this peer. Every subscribe from a verified
    /// peer takes one, whether or not it is admitted.
    fn take_token(&self, peer_fp: &str, max_subscriptions: u64, now: Instant) -> bool {
        let burst = open_rate_burst(max_subscriptions);
        let mut peers = self.lock();
        peers
            .entry(peer_fp.to_string())
            .or_default()
            .bucket
            .get_or_insert_with(|| OpenRateBucket::full(burst, now))
            .take(burst, now)
    }

    /// Count one more subscription for this peer and its (peer, module) watch
    /// route, or `None` when either is at its cap. The returned slot gives
    /// both back when dropped.
    fn reserve(
        self: &Arc<Self>,
        peer_fp: &str,
        module: &str,
        max_subscriptions: u64,
        route_cap: u64,
        routes: &Arc<dyn WatchRoutes>,
    ) -> Option<SubscriptionSlot> {
        let mut peers = self.lock();
        let peer = peers.entry(peer_fp.to_string()).or_default();
        let route_live = peer.routes.get(module).map_or(0, |route| route.live);
        if peer.live >= max_subscriptions || route_live >= route_cap {
            return None;
        }
        peer.live += 1;
        let route = peer
            .routes
            .entry(module.to_string())
            .or_insert_with(|| WatchRouteState {
                live: 0,
                lock: Arc::new(RwLock::new(())),
            });
        route.live += 1;
        Some(SubscriptionSlot {
            limits: Arc::clone(self),
            peer_fp: peer_fp.to_string(),
            module: module.to_string(),
            route_lock: Arc::clone(&route.lock),
            routes: Arc::clone(routes),
        })
    }

    /// Give one subscription back. True when its route has none left.
    fn release(&self, peer_fp: &str, module: &str) -> bool {
        let mut peers = self.lock();
        let Some(peer) = peers.get_mut(peer_fp) else {
            return false;
        };
        peer.live = peer.live.saturating_sub(1);
        let Some(route) = peer.routes.get_mut(module) else {
            return false;
        };
        route.live = route.live.saturating_sub(1);
        route.live == 0
    }

    /// Whether this exact route entry still exists with no subscription.
    fn route_idle(&self, peer_fp: &str, module: &str, lock: &Arc<RwLock<()>>) -> bool {
        self.lock()
            .get(peer_fp)
            .and_then(|peer| peer.routes.get(module))
            .is_some_and(|route| route.live == 0 && Arc::ptr_eq(&route.lock, lock))
    }

    fn forget_idle_route(&self, peer_fp: &str, module: &str, lock: &Arc<RwLock<()>>) {
        let mut peers = self.lock();
        let Some(peer) = peers.get_mut(peer_fp) else {
            return;
        };
        if peer
            .routes
            .get(module)
            .is_some_and(|route| route.live == 0 && Arc::ptr_eq(&route.lock, lock))
        {
            peer.routes.remove(module);
        }
    }

    /// Pending and open subscriptions of this peer.
    #[cfg(test)]
    pub(crate) fn live(&self, peer_fp: &str) -> u64 {
        self.lock().get(peer_fp).map_or(0, |peer| peer.live)
    }

    /// Whether the peer's watch route to this module is open.
    #[cfg(test)]
    pub(crate) fn route_open(&self, peer_fp: &str, module: &str) -> bool {
        self.lock()
            .get(peer_fp)
            .is_some_and(|peer| peer.routes.contains_key(module))
    }
}

/// One subscription's share of the peer and route limits. Dropping it gives
/// both back, and closes the route when it was the route's last subscription.
pub(crate) struct SubscriptionSlot {
    limits: Arc<SubscriptionLimits>,
    peer_fp: String,
    module: String,
    route_lock: Arc<RwLock<()>>,
    routes: Arc<dyn WatchRoutes>,
}

impl Drop for SubscriptionSlot {
    fn drop(&mut self) {
        if !self.limits.release(&self.peer_fp, &self.module) {
            return;
        }
        // Without a runtime (process teardown) there is no route left to close.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let limits = Arc::clone(&self.limits);
        let peer_fp = self.peer_fp.clone();
        let module = self.module.clone();
        let lock = Arc::clone(&self.route_lock);
        let routes = Arc::clone(&self.routes);
        runtime.spawn(async move {
            let _exclusive = lock.write().await;
            // A subscribe admitted after this slot was given back keeps the
            // route open: it counts on the route again, so it is not idle.
            if !limits.route_idle(&peer_fp, &module, &lock) {
                return;
            }
            routes.close_route(&module).await;
            limits.forget_idle_route(&peer_fp, &module, &lock);
        });
    }
}

/// How the module side of a subscription ended on its own.
#[derive(Debug)]
pub(crate) enum ModuleWatchEnd {
    /// The module sent `StreamEnd`.
    Completed,
    /// The module answered with an Error frame; the encoded error body.
    ModuleError(Vec<u8>),
    /// Anything else: route loss, connection loss, local backpressure.
    Lost(String),
}

/// A held subscription on a local module.
#[async_trait::async_trait]
pub(crate) trait ModuleWatch: Send + 'static {
    /// Cancel the held request, freeing its route credit.
    fn unsubscribe(&mut self);
    /// Resolves when the module side ends the subscription.
    async fn closed(&mut self) -> ModuleWatchEnd;
}

/// The peer's watch routes to local modules.
#[async_trait::async_trait]
pub(crate) trait WatchRoutes: Send + Sync + 'static {
    /// Send `request` to the module's management surface as a held
    /// subscription on the peer's watch route. `Ok` means the module accepted it.
    async fn subscribe(
        &self,
        module: &str,
        request: Vec<u8>,
    ) -> Result<Box<dyn ModuleWatch>, String>;
    /// Close the peer's watch route to this module; its last subscription ended.
    async fn close_route(&self, module: &str);
}

/// The production watch routes: one shared consumer, with the peer's watch
/// bind identity.
pub(crate) struct PeerWatchRoutes {
    dispatch: Arc<ConsumerDispatchShared>,
    identity: Arc<dyn Fn() -> BindIdentity + Send + Sync>,
    /// The identity each module's route was opened with, so a later close
    /// names that route even if the peer's identity stamp changed meanwhile.
    opened: StdMutex<HashMap<String, BindIdentity>>,
}

impl PeerWatchRoutes {
    pub(crate) fn new(
        dispatch: Arc<ConsumerDispatchShared>,
        identity: Arc<dyn Fn() -> BindIdentity + Send + Sync>,
    ) -> Self {
        Self {
            dispatch,
            identity,
            opened: StdMutex::new(HashMap::new()),
        }
    }
}

#[async_trait::async_trait]
impl WatchRoutes for PeerWatchRoutes {
    async fn subscribe(
        &self,
        module: &str,
        request: Vec<u8>,
    ) -> Result<Box<dyn ModuleWatch>, String> {
        let identity = (self.identity)();
        self.opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(module.to_string(), identity.clone());
        self.dispatch
            .subscribe_management(module, identity, request)
            .await
    }

    async fn close_route(&self, module: &str) {
        let identity = self
            .opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(module)
            .unwrap_or_else(|| (self.identity)());
        self.dispatch.close_management_route(module, identity).await;
    }
}

/// The session's main send path, for the frames this file writes.
#[async_trait::async_trait]
pub(crate) trait SubscriptionWire: Send + Sync + 'static {
    async fn send(&self, header: FedHeader, body: Vec<u8>);
}

#[async_trait::async_trait]
impl SubscriptionWire for SessionHandle {
    async fn send(&self, header: FedHeader, body: Vec<u8>) {
        let header_json = fed_core::frame::subscription_header(&header)
            .expect("serving-side subscription headers are valid");
        // A closed session carries no frames; its subscriptions end without one.
        let _ = SessionHandle::send(self, OutboundFrame { header_json, body }).await;
    }
}

/// The session's view of the peer's authority.
pub(crate) trait SubscriptionAuthority: Send + Sync + 'static {
    /// The peer's current authority.
    fn snapshot(&self) -> DispatchAuthoritySnapshot;
    /// The membership gate is open and the session is not in a rotation drain.
    fn serving_gate_open(&self) -> bool;
    /// Recheck, after the module accepted, that nothing in `snapshot` changed
    /// and the operation is still exposed (the forwarder's final-start fence).
    fn still_exposed(
        &self,
        peer: &Peer,
        module: &str,
        op: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> bool;
}

/// A subscription the module accepted and the peer was told is open. It owns
/// the module side (through its watcher task) and the limit slot until
/// [`ServedSubscription::release`] gives both back.
pub(crate) struct ServedSubscription {
    module: String,
    op: String,
    opened_at: Instant,
    held: StdMutex<Option<HeldSubscription>>,
}

struct HeldSubscription {
    /// Asks the watcher task to unsubscribe the module side; the inner sender
    /// acknowledges that it did. Dropping it also makes the watcher unsubscribe.
    stop: oneshot::Sender<oneshot::Sender<()>>,
    _slot: SubscriptionSlot,
}

type StopRequest = oneshot::Receiver<oneshot::Sender<()>>;

impl ServedSubscription {
    fn new(module: String, op: String, slot: SubscriptionSlot) -> (Arc<Self>, StopRequest) {
        let (stop, stop_rx) = oneshot::channel();
        let served = Arc::new(Self {
            module,
            op,
            opened_at: Instant::now(),
            held: StdMutex::new(Some(HeldSubscription { stop, _slot: slot })),
        });
        (served, stop_rx)
    }

    /// Unsubscribe the module side first, which frees its route credit, then
    /// give back the limit slot. True only for the first call.
    async fn release(&self) -> bool {
        let held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(held) = held else {
            return false;
        };
        let HeldSubscription { stop, _slot: slot } = held;
        let (ack, acked) = oneshot::channel();
        if stop.send(ack).is_ok() {
            // An error means the watcher already saw the module end first.
            let _ = acked.await;
        }
        drop(slot);
        true
    }
}

/// Watch the module side until the module ends it or the subscription is
/// released. The relay is held weakly so a closed session is not kept alive.
fn spawn_watcher(
    relay: Weak<SubscriptionRelay>,
    id: u64,
    mut watch: Box<dyn ModuleWatch>,
    mut stop: StopRequest,
) {
    tokio::spawn(async move {
        let end = tokio::select! {
            biased;
            request = &mut stop => {
                watch.unsubscribe();
                drop(watch);
                if let Ok(ack) = request {
                    let _ = ack.send(());
                }
                return;
            }
            end = watch.closed() => end,
        };
        // A release racing this end must not wait for an acknowledgement
        // from this task, which is no longer listening.
        drop(stop);
        drop(watch);
        if let Some(relay) = relay.upgrade() {
            relay.module_ended(id, end).await;
        }
    });
}

enum Entry {
    /// Admitted and sent to the module; waiting for it to accept.
    Pending {
        module: String,
        op: String,
    },
    /// Accepted and rechecked; `open` is being recorded and sent.
    Opening {
        unsubscribe_requested: bool,
    },
    Open(Arc<ServedSubscription>),
}

/// Everything a session's [`SubscriptionRelay`] is built from.
pub(crate) struct RelayParts {
    pub peer: Arc<Peer>,
    /// The peer's hello incarnation, recorded in audit rows.
    pub incarnation: String,
    pub wire: Arc<dyn SubscriptionWire>,
    pub store: Arc<FedStore>,
    pub authority: Arc<dyn SubscriptionAuthority>,
    pub drain: Arc<ServingDrain>,
    pub catalog: watch::Receiver<CatalogWatchValue>,
    pub limits: Arc<SubscriptionLimits>,
    pub routes: Arc<dyn WatchRoutes>,
}

struct Admitted {
    request: Vec<u8>,
    slot: SubscriptionSlot,
    snapshot: DispatchAuthoritySnapshot,
}

/// One session's subscriptions, from `subscribe` to their single terminal.
pub(crate) struct SubscriptionRelay {
    peer: Arc<Peer>,
    peer_fp: String,
    incarnation: String,
    wire: Arc<dyn SubscriptionWire>,
    store: Arc<FedStore>,
    authority: Arc<dyn SubscriptionAuthority>,
    drain: Arc<ServingDrain>,
    catalog: watch::Receiver<CatalogWatchValue>,
    limits: Arc<SubscriptionLimits>,
    routes: Arc<dyn WatchRoutes>,
    entries: StdMutex<HashMap<u64, Entry>>,
}

impl SubscriptionRelay {
    pub(crate) fn new(parts: RelayParts) -> Arc<Self> {
        Arc::new(Self {
            peer_fp: parts.peer.public_key.fingerprint(),
            peer: parts.peer,
            incarnation: parts.incarnation,
            wire: parts.wire,
            store: parts.store,
            authority: parts.authority,
            drain: parts.drain,
            catalog: parts.catalog,
            limits: parts.limits,
            routes: parts.routes,
            entries: StdMutex::new(HashMap::new()),
        })
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<u64, Entry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Handle an inbound `subscribe`. The session codec has already checked
    /// the frame and that its id is above every earlier one. Admission is
    /// decided here; an admitted subscription is sent to the module by its own
    /// task, so the session keeps reading frames, `unsubscribe` included,
    /// while the module decides.
    pub(crate) async fn on_subscribe(
        self: &Arc<Self>,
        id: u64,
        module: String,
        op: String,
        body: Vec<u8>,
    ) {
        match self.admit(&module, &op, &body) {
            Err(code) => self.refuse(id, &module, &op, code).await,
            Ok(admitted) => {
                self.entries().insert(
                    id,
                    Entry::Pending {
                        module: module.clone(),
                        op: op.clone(),
                    },
                );
                tokio::spawn(Arc::clone(self).dispatch(id, module, op, admitted));
            }
        }
    }

    /// The admission checks, in order; the first failure answers:
    ///
    /// 1. the peer is verified (`fed_not_exposed`);
    /// 2. the membership gate is open and neither a daemon drain nor a
    ///    rotation drain is under way (`fed_target_unavailable`);
    /// 3. the module is configured for the peer (`fed_unknown_module`);
    /// 4. a local catalog is held and lists the module (`fed_target_unavailable`);
    /// 5. exposure is determinate (`fed_target_unavailable`);
    /// 6. the operation is exposed and not on the never-federate list
    ///    (`fed_not_exposed`);
    /// 7. the operation is a watch (`fed_not_exposed`);
    /// 8. the module is not serial (`fed_not_exposed`);
    /// 9. a non-empty body is one strict-JSON value (`fed_bad_call`); an empty
    ///    body is valid;
    /// 10. a token was available and the peer and route are under their caps
    ///     (`fed_subscription_limit`).
    ///
    /// Check 11, the module accepting (`fed_target_unavailable`), happens in
    /// [`SubscriptionRelay::dispatch`].
    fn admit(&self, module: &str, op: &str, body: &[u8]) -> Result<Admitted, &'static str> {
        let snapshot = self.authority.snapshot();
        if !snapshot.effective_verified {
            return Err(FED_NOT_EXPOSED);
        }
        // Taken now, so a subscribe refused by a later check still costs a
        // token; whether one was there is answered at the limits check.
        let max_subscriptions = self.peer.max_subscriptions;
        let has_token = self
            .limits
            .take_token(&self.peer_fp, max_subscriptions, Instant::now());
        if !self.authority.serving_gate_open() || self.drain.is_draining() {
            return Err(FED_TARGET_UNAVAILABLE);
        }
        let static_expose = &snapshot.static_expose;
        let org_grant = snapshot.org_grant_exposure.as_deref();
        // A module named by either the static profile or the org grant is
        // configured. An org grant of `Some([])` therefore leaves a statically
        // exposed module configured, and the exposure check refuses it.
        if !self
            .peer
            .configured_module(module, static_expose, org_grant)
            && !self.peer.configured_module(module, static_expose, None)
        {
            return Err(FED_UNKNOWN_MODULE);
        }
        let (concurrency, is_watch) = {
            let catalog = self.catalog.borrow();
            let Some(Ok(catalog)) = catalog.as_ref() else {
                return Err(FED_TARGET_UNAVAILABLE);
            };
            let Some(local) = catalog
                .modules
                .iter()
                .find(|local| local.module_id == module)
            else {
                return Err(FED_TARGET_UNAVAILABLE);
            };
            (local.management_concurrency, local.is_watch_operation(op))
        };
        if snapshot.exposure_indeterminate {
            return Err(FED_TARGET_UNAVAILABLE);
        }
        if NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&op)
            || !self.peer.exposes_operation(
                module,
                op,
                snapshot.effective_verified,
                static_expose,
                org_grant,
            )
        {
            return Err(FED_NOT_EXPOSED);
        }
        if !is_watch {
            return Err(FED_NOT_EXPOSED);
        }
        // One held watch would take a serial module's only route credit.
        if concurrency == WireConcurrency::Serial {
            return Err(FED_NOT_EXPOSED);
        }
        let request = module_request(op, body).ok_or(FED_BAD_CALL)?;
        if !has_token {
            return Err(FED_SUBSCRIPTION_LIMIT);
        }
        let slot = self
            .limits
            .reserve(
                &self.peer_fp,
                module,
                max_subscriptions,
                watch_route_cap(max_subscriptions, concurrency),
                &self.routes,
            )
            .ok_or(FED_SUBSCRIPTION_LIMIT)?;
        Ok(Admitted {
            request,
            slot,
            snapshot,
        })
    }

    /// Send an admitted subscription to the module and, once it accepts and
    /// the peer's authority still allows it, open it.
    async fn dispatch(self: Arc<Self>, id: u64, module: String, op: String, admitted: Admitted) {
        let Admitted {
            request,
            slot,
            snapshot,
        } = admitted;
        let subscribed = {
            let _opening = slot.route_lock.read().await;
            self.routes.subscribe(&module, request).await
        };
        let mut watch = match subscribed {
            Ok(watch) => watch,
            Err(error) => {
                tracing::info!(target: "subscription",
                    "module {module} did not accept subscription {id} from peer {}: {error}",
                    self.peer.name
                );
                drop(slot);
                // The module's own refusal is not relayed, only that the
                // target could not take the subscription.
                if self.take_pending(id) {
                    self.refuse(id, &module, &op, FED_TARGET_UNAVAILABLE).await;
                }
                return;
            }
        };
        if !self.is_pending(id) {
            // Cancelled while the module decided; already answered.
            watch.unsubscribe();
            return;
        }
        if !self
            .authority
            .still_exposed(&self.peer, &module, &op, &snapshot)
        {
            watch.unsubscribe();
            drop(watch);
            drop(slot);
            if self.take_pending(id) {
                self.refuse(id, &module, &op, FED_NOT_EXPOSED).await;
            }
            return;
        }
        if !self.begin_opening(id) {
            watch.unsubscribe();
            return;
        }
        self.audit(id, &module, &op, DECISION_OPENED, None, None)
            .await;
        self.wire.send(FedHeader::Open { id }, Vec::new()).await;
        let (served, stop) = ServedSubscription::new(module, op, slot);
        let unsubscribe_requested = {
            let mut entries = self.entries();
            match entries.remove(&id) {
                Some(Entry::Opening {
                    unsubscribe_requested: false,
                }) => {
                    entries.insert(id, Entry::Open(Arc::clone(&served)));
                    false
                }
                _ => true,
            }
        };
        if unsubscribe_requested {
            watch.unsubscribe();
            drop(watch);
            drop(stop);
            self.finish(id, &served, END_UNSUBSCRIBED).await;
        } else {
            // No await since the entry became Open, so a concurrent release
            // that sends a stop request finds the watcher already started.
            spawn_watcher(Arc::downgrade(&self), id, watch, stop);
        }
    }

    /// Handle an inbound `unsubscribe`. Before `open` it is answered with
    /// `subscription_refused {fed_cancelled}`; after it the subscription ends
    /// `unsubscribed`. An id that is unknown, refused or already ended may race
    /// its terminal, so it is ignored without a frame.
    pub(crate) async fn on_unsubscribe(&self, id: u64) {
        enum Action {
            Cancel { module: String, op: String },
            End,
            Nothing,
        }
        let action = {
            let mut entries = self.entries();
            match entries.remove(&id) {
                Some(Entry::Pending { module, op }) => Action::Cancel { module, op },
                Some(Entry::Opening { .. }) => {
                    // `open` is already on its way; the opening task ends the
                    // subscription right after it.
                    entries.insert(
                        id,
                        Entry::Opening {
                            unsubscribe_requested: true,
                        },
                    );
                    Action::Nothing
                }
                Some(open @ Entry::Open(_)) => {
                    entries.insert(id, open);
                    Action::End
                }
                None => Action::Nothing,
            }
        };
        match action {
            Action::Cancel { module, op } => self.refuse(id, &module, &op, FED_CANCELLED).await,
            Action::End => {
                self.end(id, END_UNSUBSCRIBED).await;
            }
            Action::Nothing => {}
        }
    }

    /// End an open subscription with `reason`. This is the one way an open
    /// subscription ends with a frame: the module side is unsubscribed and the
    /// limits released first, then the `subscription_ended` row is written and
    /// `end` is sent. False when the id is not open, so a later trigger for
    /// the same subscription does nothing.
    pub(crate) async fn end(&self, id: u64, reason: &str) -> bool {
        let served = {
            let mut entries = self.entries();
            let served = match entries.get(&id) {
                Some(Entry::Open(served)) => Arc::clone(served),
                _ => return false,
            };
            entries.remove(&id);
            served
        };
        self.finish(id, &served, reason).await
    }

    async fn finish(&self, id: u64, served: &ServedSubscription, reason: &str) -> bool {
        if !served.release().await {
            return false;
        }
        let duration_ms = u64::try_from(served.opened_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.audit(
            id,
            &served.module,
            &served.op,
            DECISION_ENDED,
            Some(reason),
            Some(duration_ms),
        )
        .await;
        self.wire
            .send(
                FedHeader::End {
                    id,
                    reason: reason.to_string(),
                },
                Vec::new(),
            )
            .await;
        true
    }

    async fn module_ended(&self, id: u64, end: ModuleWatchEnd) {
        let reason = match &end {
            ModuleWatchEnd::Completed => END_COMPLETED,
            ModuleWatchEnd::ModuleError(body) => {
                tracing::info!(target: "subscription",
                    "module side of subscription {id} from peer {} answered an error ({} bytes)",
                    self.peer.name,
                    body.len()
                );
                END_MODULE_RESTARTED
            }
            ModuleWatchEnd::Lost(cause) => {
                tracing::info!(target: "subscription",
                    "module side of subscription {id} from peer {} was lost: {cause}",
                    self.peer.name
                );
                END_MODULE_RESTARTED
            }
        };
        self.end(id, reason).await;
    }

    fn take_pending(&self, id: u64) -> bool {
        let mut entries = self.entries();
        if matches!(entries.get(&id), Some(Entry::Pending { .. })) {
            entries.remove(&id);
            true
        } else {
            false
        }
    }

    fn is_pending(&self, id: u64) -> bool {
        matches!(self.entries().get(&id), Some(Entry::Pending { .. }))
    }

    fn begin_opening(&self, id: u64) -> bool {
        let mut entries = self.entries();
        match entries.get_mut(&id) {
            Some(entry @ Entry::Pending { .. }) => {
                *entry = Entry::Opening {
                    unsubscribe_requested: false,
                };
                true
            }
            _ => false,
        }
    }

    /// Write the refusal row, then send the refusal.
    async fn refuse(&self, id: u64, module: &str, op: &str, code: &str) {
        self.audit(id, module, op, DECISION_REFUSED, Some(code), None)
            .await;
        self.wire
            .send(
                FedHeader::SubscriptionRefused {
                    id,
                    code: code.to_string(),
                },
                Vec::new(),
            )
            .await;
    }

    /// Append one `fed_audit` row and return once it is written, so the row
    /// exists before the frame it records reaches the wire. Bodies are never
    /// recorded. A failed append is logged and does not stop the frame, as
    /// for calls.
    async fn audit(
        &self,
        id: u64,
        module: &str,
        op: &str,
        decision: &str,
        outcome: Option<&str>,
        duration_ms: Option<u64>,
    ) {
        let event = AuditEvent {
            ts_unix_ms: now_unix_ms(),
            peer_fingerprint: self.peer_fp.clone(),
            incarnation: self.incarnation.clone(),
            seq: id,
            module: module.to_string(),
            tool: op.to_string(),
            decision: decision.to_string(),
            outcome: outcome.map(str::to_string),
            duration_ms,
            detail: None,
        };
        let store = Arc::clone(&self.store);
        match tokio::task::spawn_blocking(move || store.append_audit(&event)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(target: "subscription", "subscription audit append failed: {error}")
            }
            Err(error) => {
                tracing::error!(target: "subscription", "subscription audit task failed: {error}")
            }
        }
    }
}

/// Scripted modules and authority for subscription tests, shared with the
/// session tests in `runtime.rs`.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Semaphore;

    /// What the test can see and do to one accepted module subscription.
    pub(crate) struct WatchProbe {
        unsubscribed: Arc<AtomicBool>,
        end: StdMutex<Option<oneshot::Sender<ModuleWatchEnd>>>,
    }

    impl WatchProbe {
        pub(crate) fn unsubscribed(&self) -> bool {
            self.unsubscribed.load(Ordering::SeqCst)
        }

        /// End the subscription from the module side.
        pub(crate) fn end(&self, end: ModuleWatchEnd) {
            let sender = self.end.lock().unwrap().take();
            let _ = sender.expect("module side already ended").send(end);
        }
    }

    struct ScriptedWatch {
        unsubscribed: Arc<AtomicBool>,
        end: Option<oneshot::Receiver<ModuleWatchEnd>>,
    }

    #[async_trait::async_trait]
    impl ModuleWatch for ScriptedWatch {
        fn unsubscribe(&mut self) {
            self.unsubscribed.store(true, Ordering::SeqCst);
        }

        async fn closed(&mut self) -> ModuleWatchEnd {
            match self.end.take() {
                Some(end) => match end.await {
                    Ok(end) => end,
                    Err(_) => std::future::pending().await,
                },
                None => std::future::pending().await,
            }
        }
    }

    /// A module that records every subscribe it receives and accepts it,
    /// unless told to refuse or to hold its answer.
    pub(crate) struct ScriptedRoutes {
        requests: StdMutex<Vec<(String, Vec<u8>)>>,
        seen: watch::Sender<usize>,
        refuse: AtomicBool,
        hold: StdMutex<Option<Arc<Semaphore>>>,
        watches: StdMutex<Vec<Arc<WatchProbe>>>,
        closed: StdMutex<Vec<String>>,
        closes: watch::Sender<usize>,
    }

    impl ScriptedRoutes {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                requests: StdMutex::new(Vec::new()),
                seen: watch::channel(0).0,
                refuse: AtomicBool::new(false),
                hold: StdMutex::new(None),
                watches: StdMutex::new(Vec::new()),
                closed: StdMutex::new(Vec::new()),
                closes: watch::channel(0).0,
            })
        }

        /// Refuse every later subscribe.
        pub(crate) fn refuse(&self) {
            self.refuse.store(true, Ordering::SeqCst);
        }

        /// Hold every later answer until the returned semaphore gets a permit
        /// per subscribe.
        pub(crate) fn hold(&self) -> Arc<Semaphore> {
            let gate = Arc::new(Semaphore::new(0));
            *self.hold.lock().unwrap() = Some(Arc::clone(&gate));
            gate
        }

        pub(crate) fn requests(&self) -> Vec<(String, Vec<u8>)> {
            self.requests.lock().unwrap().clone()
        }

        pub(crate) async fn wait_requests(&self, count: usize) {
            let mut seen = self.seen.subscribe();
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                seen.wait_for(|seen| *seen >= count),
            )
            .await
            .expect("the module never received the subscribe")
            .unwrap();
        }

        pub(crate) fn watch_count(&self) -> usize {
            self.watches.lock().unwrap().len()
        }

        pub(crate) fn watch(&self, index: usize) -> Arc<WatchProbe> {
            Arc::clone(&self.watches.lock().unwrap()[index])
        }

        pub(crate) fn closed_routes(&self) -> Vec<String> {
            self.closed.lock().unwrap().clone()
        }

        pub(crate) async fn wait_closes(&self, count: usize) {
            let mut closes = self.closes.subscribe();
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                closes.wait_for(|closes| *closes >= count),
            )
            .await
            .expect("the watch route was never closed")
            .unwrap();
        }
    }

    #[async_trait::async_trait]
    impl WatchRoutes for ScriptedRoutes {
        async fn subscribe(
            &self,
            module: &str,
            request: Vec<u8>,
        ) -> Result<Box<dyn ModuleWatch>, String> {
            self.requests
                .lock()
                .unwrap()
                .push((module.to_string(), request));
            self.seen.send_modify(|seen| *seen += 1);
            let hold = self.hold.lock().unwrap().clone();
            if let Some(hold) = hold {
                hold.acquire().await.unwrap().forget();
            }
            if self.refuse.load(Ordering::SeqCst) {
                return Err("scripted module refusal: secret detail".to_string());
            }
            let (end, ended) = oneshot::channel();
            let probe = Arc::new(WatchProbe {
                unsubscribed: Arc::new(AtomicBool::new(false)),
                end: StdMutex::new(Some(end)),
            });
            self.watches.lock().unwrap().push(Arc::clone(&probe));
            Ok(Box::new(ScriptedWatch {
                unsubscribed: Arc::clone(&probe.unsubscribed),
                end: Some(ended),
            }))
        }

        async fn close_route(&self, module: &str) {
            self.closed.lock().unwrap().push(module.to_string());
            self.closes.send_modify(|closes| *closes += 1);
        }
    }

    /// An authority whose state the test sets. Its recheck follows the call
    /// path's final-start fence: any authority change fails it, as does an
    /// operation that is no longer exposed.
    pub(crate) struct ScriptedAuthority {
        current: StdMutex<DispatchAuthoritySnapshot>,
        gate_open: AtomicBool,
    }

    impl ScriptedAuthority {
        pub(crate) fn verified(static_expose: Vec<fed_core::profile::ExposeEntry>) -> Arc<Self> {
            Arc::new(Self {
                current: StdMutex::new(DispatchAuthoritySnapshot {
                    effective_verified: true,
                    org_grant_exposure: None,
                    static_expose: static_expose.into(),
                    exposure_indeterminate: false,
                    session_generation: 1,
                    authority_generation: 1,
                    local_membership_generation: 0,
                    exposure_provenance: crate::store::ExposureProvenance::Local,
                    exposure_generation: 0,
                }),
                gate_open: AtomicBool::new(true),
            })
        }

        /// Change the authority, as a profile reload or reconcile would.
        pub(crate) fn change(&self, change: impl FnOnce(&mut DispatchAuthoritySnapshot)) {
            let mut current = self.current.lock().unwrap();
            change(&mut current);
            current.authority_generation += 1;
        }

        pub(crate) fn close_gate(&self) {
            self.gate_open.store(false, Ordering::SeqCst);
        }
    }

    impl SubscriptionAuthority for ScriptedAuthority {
        fn snapshot(&self) -> DispatchAuthoritySnapshot {
            self.current.lock().unwrap().clone()
        }

        fn serving_gate_open(&self) -> bool {
            self.gate_open.load(Ordering::SeqCst)
        }

        fn still_exposed(
            &self,
            peer: &Peer,
            module: &str,
            op: &str,
            snapshot: &DispatchAuthoritySnapshot,
        ) -> bool {
            let current = self.current.lock().unwrap();
            current.authority_generation == snapshot.authority_generation
                && !current.exposure_indeterminate
                && peer.exposes_operation(
                    module,
                    op,
                    current.effective_verified,
                    &current.static_expose,
                    current.org_grant_exposure.as_deref(),
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{ScriptedAuthority, ScriptedRoutes};
    use super::*;
    use crate::subc::LocalCatalog;
    use cortexkit_store::{StorageBackend, StorageDescriptor};
    use fed_core::{
        catalog::{LocalModule, ManagementOp, ManagementSurface, WireOpKind},
        identity::DeviceKeypair,
        profile::{ExposeEntry, Profile},
    };
    use std::{
        path::{Path, PathBuf},
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::sync::mpsc;

    const MODULE: &str = "quota";
    const WATCH: &str = "usage.watch";
    const BODY: &[u8] = br#"{"cursor":1}"#;
    const INCARNATION: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";

    /// One frame the relay sent, with the audit rows for its id that existed
    /// at that moment and the peer's live count then.
    #[derive(Debug)]
    struct Sent {
        header: FedHeader,
        audit: Vec<(String, Option<String>)>,
        live: u64,
    }

    struct RecordingWire {
        sent: mpsc::UnboundedSender<Sent>,
        dir: PathBuf,
        limits: Arc<SubscriptionLimits>,
        peer_fp: String,
    }

    fn header_id(header: &FedHeader) -> u64 {
        match header {
            FedHeader::Open { id }
            | FedHeader::SubscriptionRefused { id, .. }
            | FedHeader::End { id, .. } => *id,
            other => panic!("unexpected frame {other:?}"),
        }
    }

    fn audit_rows(dir: &Path, id: u64) -> Vec<(String, Option<String>)> {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT decision, outcome FROM fed_audit
                 WHERE incarnation = ?1 AND seq = ?2 ORDER BY row_id ASC",
            )
            .unwrap();
        statement
            .query_map(rusqlite::params![INCARNATION, id as i64], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    #[async_trait::async_trait]
    impl SubscriptionWire for RecordingWire {
        async fn send(&self, header: FedHeader, body: Vec<u8>) {
            assert!(body.is_empty(), "these frames carry no body");
            let audit = audit_rows(&self.dir, header_id(&header));
            let live = self.limits.live(&self.peer_fp);
            let _ = self.sent.send(Sent {
                header,
                audit,
                live,
            });
        }
    }

    fn temp_store() -> (Arc<FedStore>, PathBuf) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fed-subscription-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let descriptor = StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        };
        (Arc::new(FedStore::open(&descriptor).unwrap()), dir)
    }

    fn operation(module: &str, op: &str) -> ExposeEntry {
        ExposeEntry::Operation {
            module: module.to_string(),
            operation: op.to_string(),
        }
    }

    fn peer(expose: &[ExposeEntry], max_subscriptions: u64) -> Arc<Peer> {
        let own = DeviceKeypair::generate().unwrap().public();
        let peer_hex = DeviceKeypair::generate().unwrap().public().to_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{"test": {{"expose": {}}}}},
              "peers": [
                {{ "name": "p", "public_key_hex": "{peer_hex}",
                   "expose_profile": "test",
                   "max_subscriptions": {max_subscriptions},
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#,
            serde_json::to_string(expose).unwrap()
        );
        Arc::new(Profile::parse(&json, own).unwrap().peers.remove(0))
    }

    fn module(id: &str, ops: &[(&str, Option<&str>)], concurrency: WireConcurrency) -> LocalModule {
        LocalModule {
            module_id: id.to_string(),
            module_version: "1.0.0".to_string(),
            concurrency: None,
            tools: Vec::new(),
            management: Some(ManagementSurface {
                operations: ops
                    .iter()
                    .map(|(name, _)| ManagementOp {
                        name: name.to_string(),
                        kind: WireOpKind::Query,
                    })
                    .collect(),
                config_schema: serde_json::json!({"type": "object"}),
            }),
            management_concurrency: concurrency,
            operation_delivery: ops
                .iter()
                .filter_map(|(name, delivery)| {
                    delivery.map(|delivery| (name.to_string(), delivery.to_string()))
                })
                .collect(),
        }
    }

    fn catalog(modules: Vec<LocalModule>) -> CatalogWatchValue {
        Some(Ok(Arc::new(LocalCatalog {
            generation: 1,
            modules,
        })))
    }

    fn quota_catalog(concurrency: WireConcurrency) -> CatalogWatchValue {
        catalog(vec![module(
            MODULE,
            &[
                (WATCH, Some("watch")),
                ("usage.get", None),
                ("usage.peek", Some("stream")),
            ],
            concurrency,
        )])
    }

    struct Fixture {
        relay: Arc<SubscriptionRelay>,
        sent: mpsc::UnboundedReceiver<Sent>,
        routes: Arc<ScriptedRoutes>,
        authority: Arc<ScriptedAuthority>,
        drain: Arc<ServingDrain>,
        catalog: watch::Sender<CatalogWatchValue>,
        limits: Arc<SubscriptionLimits>,
        peer: Arc<Peer>,
        store: Arc<FedStore>,
        dir: PathBuf,
    }

    impl Fixture {
        fn new(max_subscriptions: u64) -> Self {
            let expose = vec![
                operation(MODULE, WATCH),
                operation(MODULE, "usage.get"),
                operation(MODULE, "usage.peek"),
            ];
            let peer = peer(&expose, max_subscriptions);
            Self::session(
                peer,
                SubscriptionLimits::new(),
                ScriptedAuthority::verified(expose),
                quota_catalog(WireConcurrency::ModuleManaged),
            )
        }

        /// A session of `peer` that shares `limits` with any other session.
        fn session(
            peer: Arc<Peer>,
            limits: Arc<SubscriptionLimits>,
            authority: Arc<ScriptedAuthority>,
            local: CatalogWatchValue,
        ) -> Self {
            let (store, dir) = temp_store();
            let (sent_tx, sent) = mpsc::unbounded_channel();
            let routes = ScriptedRoutes::new();
            let drain = ServingDrain::new();
            let (catalog, catalog_rx) = watch::channel(local);
            let relay = SubscriptionRelay::new(RelayParts {
                peer: Arc::clone(&peer),
                incarnation: INCARNATION.to_string(),
                wire: Arc::new(RecordingWire {
                    sent: sent_tx,
                    dir: dir.clone(),
                    limits: Arc::clone(&limits),
                    peer_fp: peer.public_key.fingerprint(),
                }),
                store: Arc::clone(&store),
                authority: authority.clone(),
                drain: Arc::clone(&drain),
                catalog: catalog_rx,
                limits: Arc::clone(&limits),
                routes: routes.clone(),
            });
            Self {
                relay,
                sent,
                routes,
                authority,
                drain,
                catalog,
                limits,
                peer,
                store,
                dir,
            }
        }

        fn fp(&self) -> String {
            self.peer.public_key.fingerprint()
        }

        async fn subscribe_to(&self, id: u64, module: &str, op: &str, body: &[u8]) {
            self.relay
                .on_subscribe(id, module.to_string(), op.to_string(), body.to_vec())
                .await;
        }

        async fn subscribe(&self, id: u64) {
            self.subscribe_to(id, MODULE, WATCH, BODY).await;
        }

        async fn next(&mut self) -> Sent {
            tokio::time::timeout(Duration::from_secs(30), self.sent.recv())
                .await
                .expect("the relay sent no frame")
                .expect("the relay's wire is gone")
        }

        fn nothing_sent(&mut self) {
            if let Ok(sent) = self.sent.try_recv() {
                panic!("unexpected frame {sent:?}");
            }
        }

        /// The next frame must refuse `id` with `code`, after its row.
        async fn expect_refused(&mut self, id: u64, code: &str) {
            let sent = self.next().await;
            assert_eq!(
                sent.header,
                FedHeader::SubscriptionRefused {
                    id,
                    code: code.to_string()
                }
            );
            assert_eq!(
                sent.audit.last(),
                Some(&(DECISION_REFUSED.to_string(), Some(code.to_string()))),
                "the refusal row must exist before the frame is sent"
            );
        }

        async fn expect_open(&mut self, id: u64) {
            let sent = self.next().await;
            assert_eq!(sent.header, FedHeader::Open { id });
            assert_eq!(
                sent.audit,
                vec![(DECISION_OPENED.to_string(), None)],
                "the opened row must exist before open is sent"
            );
        }

        /// Refused before dispatch: the code, and nothing reached the module.
        async fn expect_refused_undispatched(&mut self, id: u64, code: &str) {
            self.expect_refused(id, code).await;
            assert!(
                self.routes.requests().is_empty(),
                "a {code} refusal must dispatch nothing"
            );
            assert_eq!(self.limits.live(&self.fp()), 0);
            self.nothing_sent();
        }

        fn cleanup(self) {
            drop(self.relay);
            drop(self.store);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Let spawned tasks run until `done` holds; the bound only stops a hang.
    async fn eventually(mut done: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while !done() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("condition never held");
    }

    #[test]
    fn route_cap_is_max_subscriptions_within_the_window_less_headroom() {
        assert_eq!(route_credit_window(WireConcurrency::Serial), 1);
        assert_eq!(route_credit_window(WireConcurrency::ModuleManaged), 32);
        assert_eq!(
            route_credit_window(WireConcurrency::StatelessParallel),
            1024
        );
        for max in [1, 16, 28, 30, 64] {
            assert_eq!(
                watch_route_cap(max, WireConcurrency::ModuleManaged),
                max.min(28)
            );
            assert_eq!(
                watch_route_cap(max, WireConcurrency::StatelessParallel),
                max
            );
        }
    }

    // Admission check 1 (see `SubscriptionRelay::admit`): an unverified peer is
    // refused. Its subscribes take no open-rate tokens, so they cannot spend a
    // verified session's burst.
    #[tokio::test(start_paused = true)]
    async fn unverified_peer_is_refused_not_exposed_without_dispatch() {
        let mut fixture = Fixture::new(16);
        fixture
            .authority
            .change(|authority| authority.effective_verified = false);
        for id in 0..=OPEN_RATE_MIN_BURST {
            fixture.subscribe(id).await;
            fixture
                .expect_refused_undispatched(id, FED_NOT_EXPOSED)
                .await;
        }
        fixture
            .authority
            .change(|authority| authority.effective_verified = true);
        fixture.subscribe(100).await;
        fixture.expect_open(100).await;
        fixture.cleanup();
    }

    // Admission check 2: a closed membership gate and a daemon drain each refuse.
    #[tokio::test]
    async fn closed_serving_gate_or_daemon_drain_is_refused_target_unavailable() {
        let mut fixture = Fixture::new(16);
        fixture.authority.close_gate();
        fixture.subscribe(1).await;
        fixture
            .expect_refused_undispatched(1, FED_TARGET_UNAVAILABLE)
            .await;
        fixture.cleanup();

        let mut fixture = Fixture::new(16);
        assert!(fixture.drain.begin_draining());
        fixture.subscribe(1).await;
        fixture
            .expect_refused_undispatched(1, FED_TARGET_UNAVAILABLE)
            .await;
        fixture.cleanup();
    }

    // Admission check 3: a module the peer's exposure does not name is refused.
    #[tokio::test]
    async fn unconfigured_module_is_refused_unknown_module() {
        let mut fixture = Fixture::new(16);
        fixture.subscribe_to(1, "other", WATCH, BODY).await;
        fixture
            .expect_refused_undispatched(1, FED_UNKNOWN_MODULE)
            .await;
        fixture.cleanup();
    }

    // Admission check 4: no local catalog, or one without the module, refuses.
    #[tokio::test]
    async fn missing_catalog_or_module_is_refused_target_unavailable() {
        let mut fixture = Fixture::new(16);
        fixture.catalog.send_replace(None);
        fixture.subscribe(1).await;
        fixture
            .expect_refused_undispatched(1, FED_TARGET_UNAVAILABLE)
            .await;
        fixture.catalog.send_replace(catalog(vec![module(
            "other",
            &[(WATCH, Some("watch"))],
            WireConcurrency::ModuleManaged,
        )]));
        fixture.subscribe(2).await;
        fixture
            .expect_refused_undispatched(2, FED_TARGET_UNAVAILABLE)
            .await;
        fixture.cleanup();
    }

    // Admission check 5: indeterminate exposure refuses.
    #[tokio::test]
    async fn indeterminate_exposure_is_refused_target_unavailable() {
        let mut fixture = Fixture::new(16);
        fixture
            .authority
            .change(|authority| authority.exposure_indeterminate = true);
        fixture.subscribe(1).await;
        fixture
            .expect_refused_undispatched(1, FED_TARGET_UNAVAILABLE)
            .await;
        fixture.cleanup();
    }

    // Admission check 6: a watch the peer's exposure does not list is refused.
    #[tokio::test]
    async fn unexposed_operation_is_refused_not_exposed() {
        let mut fixture = Fixture::new(16);
        fixture.catalog.send_replace(catalog(vec![module(
            MODULE,
            &[(WATCH, Some("watch")), ("usage.hidden", Some("watch"))],
            WireConcurrency::ModuleManaged,
        )]));
        fixture.subscribe_to(1, MODULE, "usage.hidden", BODY).await;
        fixture
            .expect_refused_undispatched(1, FED_NOT_EXPOSED)
            .await;
        fixture.cleanup();
    }

    // Admission check 6: an org grant takes precedence, and `Some([])` denies everything
    // the static profile exposes.
    #[tokio::test]
    async fn empty_org_grant_denies_a_statically_exposed_watch() {
        let mut fixture = Fixture::new(16);
        fixture
            .authority
            .change(|authority| authority.org_grant_exposure = Some(Arc::from([])));
        fixture.subscribe(1).await;
        fixture
            .expect_refused_undispatched(1, FED_NOT_EXPOSED)
            .await;
        fixture.cleanup();
    }

    // Admission check 6: the never-federate list holds even when the profile exposes it.
    #[tokio::test]
    async fn never_federated_operation_is_refused_not_exposed() {
        let op = crate::forwarder::PEER_KEYS_READ_OPERATION;
        let expose = vec![operation("callosum", op)];
        let mut fixture = Fixture::session(
            peer(&expose, 16),
            SubscriptionLimits::new(),
            ScriptedAuthority::verified(expose),
            catalog(vec![module(
                "callosum",
                &[(op, Some("watch"))],
                WireConcurrency::ModuleManaged,
            )]),
        );
        fixture.subscribe_to(1, "callosum", op, BODY).await;
        fixture
            .expect_refused_undispatched(1, FED_NOT_EXPOSED)
            .await;
        fixture.cleanup();
    }

    // Admission check 7: an operation that is not a watch is refused, both a
    // unary one and one with an unknown delivery value.
    #[tokio::test]
    async fn operation_that_is_not_a_watch_is_refused_not_exposed() {
        let mut fixture = Fixture::new(16);
        fixture.subscribe_to(1, MODULE, "usage.get", BODY).await;
        fixture
            .expect_refused_undispatched(1, FED_NOT_EXPOSED)
            .await;
        fixture.subscribe_to(2, MODULE, "usage.peek", BODY).await;
        fixture
            .expect_refused_undispatched(2, FED_NOT_EXPOSED)
            .await;
        fixture.cleanup();
    }

    // Admission check 8: a serial module is refused, including a management-only module
    // whose missing management concurrency was recorded as serial.
    #[tokio::test]
    async fn serial_management_only_module_is_refused_not_exposed() {
        let mut fixture = Fixture::new(16);
        fixture
            .catalog
            .send_replace(quota_catalog(WireConcurrency::Serial));
        fixture.subscribe(1).await;
        fixture
            .expect_refused_undispatched(1, FED_NOT_EXPOSED)
            .await;
        fixture.cleanup();
    }

    // Admission check 9: a non-empty body that is not one strict-JSON value is
    // refused. Whitespace alone is not empty, and holds no value.
    #[tokio::test]
    async fn non_empty_body_that_is_not_one_strict_value_is_refused_bad_call() {
        let mut fixture = Fixture::new(64);
        let bodies: [&[u8]; 7] = [
            b"   ",
            br#"{"a":1,"a":2}"#,
            br#"{"a":{"b":1,"b":2}}"#,
            br#"1,"method":"usage.get""#,
            // Strict once spliced, but adds a member beside `params`.
            br#"1,"extra":2"#,
            b"not json",
            b"\x00\xff\x80",
        ];
        for (id, body) in bodies.into_iter().enumerate() {
            fixture.subscribe_to(id as u64, MODULE, WATCH, body).await;
            fixture
                .expect_refused_undispatched(id as u64, FED_BAD_CALL)
                .await;
        }
        fixture.cleanup();
    }

    // Admission check 9: an empty body is valid. The subscription opens and
    // the module receives `{}` as params.
    #[tokio::test]
    async fn empty_body_opens_with_empty_object_params() {
        let mut fixture = Fixture::new(16);
        fixture.subscribe_to(1, MODULE, WATCH, b"").await;
        fixture.expect_open(1).await;
        assert_eq!(
            fixture.routes.requests(),
            vec![(
                MODULE.to_string(),
                br#"{"method":"usage.watch","params":{}}"#.to_vec()
            )]
        );
        fixture.cleanup();
    }

    #[test]
    fn module_request_accepts_any_single_value_and_splices_it_verbatim() {
        assert_eq!(
            module_request(WATCH, b"").as_deref(),
            Some(&br#"{"method":"usage.watch","params":{}}"#[..]),
            "an empty body sends empty-object params"
        );
        for body in [
            &b"null"[..],
            b"7",
            b"\"cursor\"",
            b"[1,2]",
            b" {\"a\" : 1}\n",
        ] {
            let request = module_request(WATCH, body).expect("one strict JSON value");
            let mut expected = br#"{"method":"usage.watch","params":"#.to_vec();
            expected.extend_from_slice(body);
            expected.push(b'}');
            assert_eq!(request, expected);
        }
        let deep = format!("{}{}", "[".repeat(127), "]".repeat(127));
        assert!(module_request(WATCH, deep.as_bytes()).is_some());
        let too_deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(
            module_request(WATCH, too_deep.as_bytes()).is_none(),
            "the wrapped request must stay within the strict-JSON depth limit"
        );
    }

    // Admission check 10: max_subscriptions counts pending subscriptions, across the
    // peer's modules (the third subscribe goes to a module whose route is
    // empty, so only the peer-wide limit can refuse it).
    #[tokio::test]
    async fn pending_subscriptions_count_toward_max_subscriptions() {
        let expose = vec![operation(MODULE, WATCH), operation("meter", WATCH)];
        let mut fixture = Fixture::session(
            peer(&expose, 2),
            SubscriptionLimits::new(),
            ScriptedAuthority::verified(expose),
            catalog(vec![
                module(
                    MODULE,
                    &[(WATCH, Some("watch"))],
                    WireConcurrency::ModuleManaged,
                ),
                module(
                    "meter",
                    &[(WATCH, Some("watch"))],
                    WireConcurrency::ModuleManaged,
                ),
            ]),
        );
        let _held = fixture.routes.hold();
        fixture.subscribe(1).await;
        fixture.subscribe(2).await;
        fixture.routes.wait_requests(2).await;
        assert_eq!(fixture.limits.live(&fixture.fp()), 2);
        fixture.subscribe_to(3, "meter", WATCH, BODY).await;
        fixture.expect_refused(3, FED_SUBSCRIPTION_LIMIT).await;
        assert_eq!(fixture.routes.requests().len(), 2, "nothing dispatched");
        fixture.nothing_sent();
        fixture.cleanup();
    }

    // Admission check 10: the watch route cap is min(max_subscriptions, window - 4).
    #[tokio::test]
    async fn module_managed_route_is_capped_at_window_less_headroom() {
        for max in [16_u64, 30, 64] {
            let cap = max.min(28);
            let mut fixture = Fixture::new(max);
            for id in 0..cap {
                fixture.subscribe(id).await;
                fixture.expect_open(id).await;
            }
            fixture.subscribe(cap).await;
            fixture.expect_refused(cap, FED_SUBSCRIPTION_LIMIT).await;
            assert_eq!(
                fixture.routes.requests().len() as u64,
                cap,
                "the refused subscribe must dispatch nothing (max {max})"
            );
            assert_eq!(fixture.limits.live(&fixture.fp()), cap);
            fixture.cleanup();
        }
    }

    #[tokio::test]
    async fn stateless_parallel_route_is_capped_only_by_max_subscriptions() {
        let mut fixture = Fixture::new(64);
        fixture
            .catalog
            .send_replace(quota_catalog(WireConcurrency::StatelessParallel));
        for id in 0..64 {
            fixture.subscribe(id).await;
            fixture.expect_open(id).await;
        }
        fixture.subscribe(64).await;
        fixture.expect_refused(64, FED_SUBSCRIPTION_LIMIT).await;
        assert_eq!(fixture.routes.requests().len(), 64);
        fixture.cleanup();
    }

    // Admission check 10: the open-rate bucket holds max(30, max_subscriptions) tokens and
    // refills 0.5 a second. The module refuses every subscribe here so no
    // subscription stays live and only the bucket can refuse.
    #[tokio::test(start_paused = true)]
    async fn open_rate_bucket_refuses_past_its_burst_until_it_refills() {
        for max in [16_u64, 30, 31, 64] {
            let burst = max.max(30);
            let mut fixture = Fixture::new(max);
            fixture.routes.refuse();
            for id in 0..burst {
                fixture.subscribe(id).await;
                fixture.expect_refused(id, FED_TARGET_UNAVAILABLE).await;
            }
            assert_eq!(fixture.routes.requests().len() as u64, burst);
            fixture.subscribe(burst).await;
            fixture.expect_refused(burst, FED_SUBSCRIPTION_LIMIT).await;
            assert_eq!(
                fixture.routes.requests().len() as u64,
                burst,
                "a bucket refusal must dispatch nothing (max {max})"
            );
            tokio::time::advance(Duration::from_secs(2)).await;
            fixture.subscribe(burst + 1).await;
            fixture
                .expect_refused(burst + 1, FED_TARGET_UNAVAILABLE)
                .await;
            fixture.subscribe(burst + 2).await;
            fixture
                .expect_refused(burst + 2, FED_SUBSCRIPTION_LIMIT)
                .await;
            assert_eq!(fixture.routes.requests().len() as u64, burst + 1);
            fixture.cleanup();
        }
    }

    // A refused subscribe from a verified peer still takes its token.
    #[tokio::test(start_paused = true)]
    async fn refused_subscribes_from_a_verified_peer_still_take_tokens() {
        let mut fixture = Fixture::new(16);
        for id in 0..30 {
            fixture.subscribe_to(id, "other", WATCH, BODY).await;
            fixture.expect_refused(id, FED_UNKNOWN_MODULE).await;
        }
        fixture.subscribe(30).await;
        fixture.expect_refused(30, FED_SUBSCRIPTION_LIMIT).await;
        assert!(fixture.routes.requests().is_empty());
        fixture.cleanup();
    }

    // The limits belong to the peer, not the session: a second session shares
    // them, and a new session after the first is gone does not reset them.
    #[tokio::test(start_paused = true)]
    async fn limits_and_bucket_are_shared_by_the_peers_sessions() {
        let first = Fixture::new(2);
        let mut second = Fixture::session(
            Arc::clone(&first.peer),
            Arc::clone(&first.limits),
            Arc::clone(&first.authority),
            quota_catalog(WireConcurrency::ModuleManaged),
        );
        let mut first = first;
        first.subscribe(1).await;
        first.expect_open(1).await;
        second.subscribe(1).await;
        second.expect_open(1).await;
        second.subscribe(2).await;
        second.expect_refused(2, FED_SUBSCRIPTION_LIMIT).await;
        assert_eq!(second.routes.requests().len(), 1);

        // Spend the rest of the bucket's 30 tokens, then reconnect.
        let peer = Arc::clone(&first.peer);
        let limits = Arc::clone(&first.limits);
        let authority = Arc::clone(&first.authority);
        for id in 2..29 {
            first.subscribe_to(id, "other", WATCH, BODY).await;
            first.expect_refused(id, FED_UNKNOWN_MODULE).await;
        }
        first.cleanup();
        second.cleanup();
        let mut reconnected = Fixture::session(
            peer,
            limits,
            authority,
            quota_catalog(WireConcurrency::ModuleManaged),
        );
        reconnected.subscribe(1).await;
        reconnected.expect_refused(1, FED_SUBSCRIPTION_LIMIT).await;
        assert!(reconnected.routes.requests().is_empty());
        reconnected.cleanup();
    }

    // Admission check 11: the module's own refusal is not relayed.
    #[tokio::test]
    async fn module_refusal_is_answered_target_unavailable_and_releases_its_slot() {
        let mut fixture = Fixture::new(16);
        fixture.routes.refuse();
        fixture.subscribe(1).await;
        fixture.expect_refused(1, FED_TARGET_UNAVAILABLE).await;
        assert_eq!(fixture.routes.requests().len(), 1);
        assert_eq!(fixture.limits.live(&fixture.fp()), 0);
        fixture.cleanup();
    }

    // The checks run in table order: the first failing row answers.
    #[tokio::test]
    async fn admission_answers_with_the_first_failing_row() {
        let mut fixture = Fixture::new(16);
        fixture
            .subscribe_to(1, "other", "usage.hidden", b"not json")
            .await;
        fixture
            .expect_refused_undispatched(1, FED_UNKNOWN_MODULE)
            .await;
        fixture
            .catalog
            .send_replace(quota_catalog(WireConcurrency::Serial));
        fixture
            .subscribe_to(2, MODULE, "usage.get", b"not json")
            .await;
        fixture
            .expect_refused_undispatched(2, FED_NOT_EXPOSED)
            .await;
        fixture.subscribe_to(3, MODULE, WATCH, b"not json").await;
        fixture
            .expect_refused_undispatched(3, FED_NOT_EXPOSED)
            .await;
        assert!(fixture.drain.begin_draining());
        fixture.subscribe_to(4, "other", WATCH, b"not json").await;
        fixture
            .expect_refused_undispatched(4, FED_TARGET_UNAVAILABLE)
            .await;
        fixture.cleanup();
    }

    // The module gets the header op as the method and the body as params; a
    // body naming another method cannot reach it.
    #[tokio::test]
    async fn module_receives_the_header_op_with_the_body_spliced_as_params() {
        let mut fixture = Fixture::new(16);
        let body = b" {\"method\" : \"usage.get\", \"params\":{\"cursor\":17}}\n";
        fixture.subscribe_to(1, MODULE, WATCH, body).await;
        fixture.expect_open(1).await;
        let requests = fixture.routes.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0, MODULE);
        let mut expected = br#"{"method":"usage.watch","params":"#.to_vec();
        expected.extend_from_slice(body);
        expected.push(b'}');
        assert_eq!(requests[0].1, expected);
        let parsed: serde_json::Value = serde_json::from_slice(&requests[0].1).unwrap();
        assert_eq!(parsed["method"], WATCH, "only the header op is dispatched");
        fixture.cleanup();
    }

    // open is sent only after the module accepts, and after its row.
    #[tokio::test]
    async fn open_waits_for_the_module_to_accept() {
        let mut fixture = Fixture::new(16);
        let accept = fixture.routes.hold();
        fixture.subscribe(1).await;
        fixture.routes.wait_requests(1).await;
        tokio::task::yield_now().await;
        fixture.nothing_sent();
        accept.add_permits(1);
        fixture.expect_open(1).await;
        assert!(!fixture.routes.watch(0).unsubscribed());
        assert_eq!(fixture.limits.live(&fixture.fp()), 1);
        fixture.cleanup();
    }

    // An authority change while the module decides fails the final-start
    // recheck: the module side is unsubscribed and no open is sent.
    #[tokio::test]
    async fn authority_withdrawn_during_acceptance_unsubscribes_and_refuses() {
        let mut fixture = Fixture::new(16);
        let accept = fixture.routes.hold();
        fixture.subscribe(1).await;
        fixture.routes.wait_requests(1).await;
        fixture
            .authority
            .change(|authority| authority.org_grant_exposure = Some(Arc::from([])));
        accept.add_permits(1);
        let sent = fixture.next().await;
        assert_eq!(
            sent.header,
            FedHeader::SubscriptionRefused {
                id: 1,
                code: FED_NOT_EXPOSED.to_string()
            }
        );
        assert_eq!(
            sent.audit,
            vec![(
                DECISION_REFUSED.to_string(),
                Some(FED_NOT_EXPOSED.to_string())
            )],
            "no opened row, and the refusal row precedes the frame"
        );
        assert!(fixture.routes.watch(0).unsubscribed());
        assert_eq!(sent.live, 0, "the slot is released before the refusal");
        fixture.nothing_sent();
        fixture.cleanup();
    }

    #[tokio::test]
    async fn unsubscribe_before_open_is_cancelled_and_the_module_side_released() {
        let mut fixture = Fixture::new(16);
        let accept = fixture.routes.hold();
        fixture.subscribe(1).await;
        fixture.routes.wait_requests(1).await;
        fixture.relay.on_unsubscribe(1).await;
        fixture.expect_refused(1, FED_CANCELLED).await;
        accept.add_permits(1);
        eventually(|| fixture.routes.watch_count() == 1).await;
        eventually(|| fixture.limits.live(&fixture.fp()) == 0).await;
        assert!(fixture.routes.watch(0).unsubscribed());
        fixture.relay.on_unsubscribe(1).await;
        fixture.nothing_sent();
        fixture.cleanup();
    }

    #[tokio::test]
    async fn unsubscribe_after_open_releases_the_module_side_before_end() {
        let mut fixture = Fixture::new(16);
        fixture.subscribe(1).await;
        fixture.expect_open(1).await;
        fixture.relay.on_unsubscribe(1).await;
        let sent = fixture.next().await;
        assert_eq!(
            sent.header,
            FedHeader::End {
                id: 1,
                reason: END_UNSUBSCRIBED.to_string()
            }
        );
        assert_eq!(sent.live, 0, "limits are released before end is queued");
        assert_eq!(
            sent.audit.last(),
            Some(&(
                DECISION_ENDED.to_string(),
                Some(END_UNSUBSCRIBED.to_string())
            ))
        );
        assert!(fixture.routes.watch(0).unsubscribed());
        fixture.cleanup();
    }

    #[tokio::test]
    async fn unsubscribe_for_unknown_refused_or_ended_ids_is_ignored() {
        let mut fixture = Fixture::new(16);
        fixture.relay.on_unsubscribe(9).await;
        fixture.subscribe_to(1, "other", WATCH, BODY).await;
        fixture.expect_refused(1, FED_UNKNOWN_MODULE).await;
        fixture.relay.on_unsubscribe(1).await;
        fixture.subscribe(2).await;
        fixture.expect_open(2).await;
        fixture.relay.on_unsubscribe(2).await;
        let ended = fixture.next().await;
        assert!(matches!(ended.header, FedHeader::End { id: 2, .. }));
        fixture.relay.on_unsubscribe(2).await;
        assert!(!fixture.relay.end(2, END_UNSUBSCRIBED).await);
        tokio::task::yield_now().await;
        fixture.nothing_sent();
        fixture.cleanup();
    }

    #[tokio::test]
    async fn watch_route_opens_on_first_subscribe_and_closes_after_the_last() {
        let mut fixture = Fixture::new(16);
        let fp = fixture.fp();
        assert!(!fixture.limits.route_open(&fp, MODULE));
        fixture.subscribe(1).await;
        assert!(fixture.limits.route_open(&fp, MODULE));
        fixture.expect_open(1).await;
        fixture.subscribe(2).await;
        fixture.expect_open(2).await;
        assert!(fixture.relay.end(1, END_UNSUBSCRIBED).await);
        fixture.next().await;
        tokio::task::yield_now().await;
        assert!(fixture.routes.closed_routes().is_empty());
        assert!(fixture.limits.route_open(&fp, MODULE));
        assert!(fixture.relay.end(2, END_UNSUBSCRIBED).await);
        fixture.next().await;
        fixture.routes.wait_closes(1).await;
        assert_eq!(fixture.routes.closed_routes(), vec![MODULE.to_string()]);
        eventually(|| !fixture.limits.route_open(&fp, MODULE)).await;
        assert_eq!(fixture.limits.live(&fp), 0);
        fixture.cleanup();
    }

    #[tokio::test]
    async fn module_side_end_releases_the_subscription_with_one_end() {
        let mut fixture = Fixture::new(16);
        fixture.subscribe(1).await;
        fixture.expect_open(1).await;
        fixture.subscribe(2).await;
        fixture.expect_open(2).await;
        fixture.routes.watch(0).end(ModuleWatchEnd::Completed);
        let sent = fixture.next().await;
        assert_eq!(
            sent.header,
            FedHeader::End {
                id: 1,
                reason: END_COMPLETED.to_string()
            }
        );
        fixture
            .routes
            .watch(1)
            .end(ModuleWatchEnd::Lost("route closed".to_string()));
        let sent = fixture.next().await;
        assert_eq!(
            sent.header,
            FedHeader::End {
                id: 2,
                reason: END_MODULE_RESTARTED.to_string()
            }
        );
        assert_eq!(sent.live, 0);
        fixture.relay.on_unsubscribe(1).await;
        tokio::task::yield_now().await;
        fixture.nothing_sent();
        fixture.cleanup();
    }

    #[tokio::test]
    async fn closing_the_session_releases_module_sides_and_limits_without_frames() {
        let mut fixture = Fixture::new(16);
        fixture.subscribe(1).await;
        fixture.expect_open(1).await;
        let probe = fixture.routes.watch(0);
        let fp = fixture.fp();
        let limits = Arc::clone(&fixture.limits);
        let routes = Arc::clone(&fixture.routes);
        let Fixture {
            relay,
            mut sent,
            dir,
            store,
            ..
        } = fixture;
        drop(relay);
        routes.wait_closes(1).await;
        eventually(|| probe.unsubscribed()).await;
        assert_eq!(limits.live(&fp), 0);
        assert!(sent.try_recv().is_err(), "a closed session sends no end");
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}
