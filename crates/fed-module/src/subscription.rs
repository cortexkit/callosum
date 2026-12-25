//! Serving-side fed-wire subscriptions (`subscribe-v1`): admission, notice
//! relay and ending.
//!
//! A paired peer opens a subscription with a `subscribe` frame that names a
//! local module and one of its watch operations. This file decides, in a fixed
//! order, whether that subscription may start. When it may, the request goes to
//! the module as a held `SubcConsumer::subscribe` on its management surface,
//! and `open` is sent only once that request was delivered and the peer's
//! authority still allows it. The local protocol has no acceptance signal, so
//! a module that refuses answers with an Error frame, which ends the open
//! subscription `module_error`. Every refusal decided here is answered with
//! one `subscription_refused` code, and nothing reaches the module for a
//! refusal decided before dispatch.
//!
//! The limits are kept per peer fingerprint for the life of the process, so a
//! peer's concurrent sessions share them and a reconnect does not reset them:
//! at most `max_subscriptions` subscriptions (pending ones included), an
//! open-rate token bucket, and a cap on each (peer, module) watch route. A
//! peer with nothing live and a refilled bucket is forgotten, which resets
//! nothing: its next subscribe starts from the same full bucket.
//!
//! A subscription holds no call slot, no deadline and no ledger row: it is not
//! a unary call, so none of the forwarder's call machinery is involved.
//!
//! Notices: each open subscription has its own relay queue of at most
//! [`RELAY_QUEUE_NOTICES`] notices (more for a presence replay) or
//! [`RELAY_QUEUE_BYTES`] bytes (more for a review-enabled presence replay). One pump
//! task per session moves notices from those queues into the session's notice
//! lane, taking one notice from each subscription in turn. The lane has only a
//! few session-wide slots and the session driver writes from it only when
//! nothing else is waiting, so a phone that reads slowly never holds up a call
//! terminal, an `open` or an `end`. A subscription that falls behind is never
//! thinned out: one notice that does not fit ends it `lagged`, and the phone
//! resubscribes from its cursor.
//!
//! Ending: every open subscription ends once, through
//! [`SubscriptionRelay::end`], and the first trigger fixes the reason, except
//! that a later revocation, rotation or session close takes over a
//! `completed` or `module_error` end still writing its last notices. The
//! module side is unsubscribed first, freeing its route credit even while the
//! phone is not reading; then the `subscription_ended` row is written and
//! `end` is queued. For `completed` and `module_error` the notices the module
//! sent before ending are written first; every other reason discards them, so
//! no notice ever follows its `end`. When the session itself is gone no frame
//! is written, but the module side is still released and the row and log line
//! carry the reason `session_closed`, which never appears on the wire.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex, MutexGuard, Weak,
    },
    time::Duration,
};

use fed_core::time::now_ms as now_unix_ms;
use fed_core::{
    catalog::WireConcurrency,
    frame::FedHeader,
    identity::PublicKey,
    profile::Peer,
    session::{
        NoticeSendError, OutboundFrame, SessionHandle, SessionSendError, SubscriptionNoticeLane,
        NOTICE_LANE_DEPTH,
    },
};
use futures_util::{future::BoxFuture, stream::FuturesUnordered, FutureExt, StreamExt};
use subc_protocol::BindIdentity;
use tokio::{
    sync::{mpsc, oneshot, watch, Notify, RwLock},
    time::Instant,
};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::{
    forwarder::{
        body_too_large_error_body, relayed_module_error_body, CallSurfaceKind, ServingDrain,
        NEVER_FEDERATE_MANAGEMENT_OPERATIONS,
    },
    runtime::{declared_operations, CatalogWatchValue, DispatchAuthoritySnapshot, HealthState},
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
pub(crate) const END_MODULE_ERROR: &str = "module_error";
pub(crate) const END_LAGGED: &str = "lagged";
pub(crate) const END_NOT_EXPOSED: &str = "not_exposed";
pub(crate) const END_REVOKED: &str = "revoked";
pub(crate) const END_ROTATING: &str = "rotating";
pub(crate) const END_DRAINING: &str = "draining";
/// Recorded in the log and the audit row when a subscription ends because its
/// session is gone. No frame carries it: a closed session carries no frames.
pub(crate) const END_SESSION_CLOSED: &str = "session_closed";

const DECISION_OPENED: &str = "subscription_opened";
const DECISION_ENDED: &str = "subscription_ended";
const DECISION_REFUSED: &str = "subscription_refused";

/// Most notices one subscription's relay queue holds.
pub(crate) const RELAY_QUEUE_NOTICES: usize = 32;
/// Most notice body bytes one subscription's relay queue holds. A single
/// notice larger than this ends its subscription `lagged`.
pub(crate) const RELAY_QUEUE_BYTES: usize = 256 * 1024;
/// The SDK's event buffer for one held module subscription. It is larger than
/// the relay queue, so a phone that falls behind overflows the relay queue
/// first; the SDK buffer fills only if callosum itself stops taking events.
pub(crate) const MODULE_EVENT_BUFFER: usize = 128;
/// How long a `completed` or `module_error` end waits without any of its
/// subscription's queued notices being written before it gives up on them
/// and ends the subscription `lagged` instead. A phone that stops reading
/// loses its whole session to the stale-write deadline first, which is at
/// most three keepalive intervals of 60 s, so this fires only on a session
/// that stays up but never gets round to the notices. Each notice written
/// starts the wait afresh, so a slow phone still receives them all.
pub(crate) const DRAIN_STALL_LIMIT: Duration = Duration::from_secs(240);

/// Minimum open-rate burst, so a peer can open its initial watches at once.
pub(crate) const OPEN_RATE_MIN_BURST: u64 = 30;
/// Tokens returned to the bucket per second: 30 a minute.
pub(crate) const OPEN_RATE_PER_SECOND: f64 = 0.5;
const REOPEN_CREDIT_TTL: Duration = Duration::from_secs(60);
/// Route credits left for anything else on a watch route. A module's window is
/// the number of requests in flight it accepts on one route, and every held
/// subscription takes one credit until it ends.
pub(crate) const WATCH_ROUTE_HEADROOM: u64 = 4;
/// Mirrors subc-client-rs 0.34's module-managed watch lane. Admission runs
/// before route.open, so its advertised watch window is not available here.
pub(crate) const MODULE_MANAGED_WATCH_WINDOW: u64 = 24;
/// Appended to the peer's configured bind-identity session to name its watch
/// route. The SDK keys a route on its bind identity, so this keeps held
/// subscriptions off the route the peer's forwarded calls use: held watches
/// can then never take the credits those calls need. The harness stays the
/// peer's `fed-<class>:<fingerprint>` stamp, so the module applies the same
/// device-class rules to both.
pub(crate) const WATCH_ROUTE_SESSION_SUFFIX: &str = "#fed-watch";
/// Appended to the peer's configured bind-identity session to name its share
/// route, for the same reason as the watch suffix: the SDK keys a route on
/// its bind identity, so share calls get their own route and never share —
/// or close, through the build-class rebind — the app session's cached one.
pub(crate) const SHARE_ROUTE_SESSION_SUFFIX: &str = "#fed-share";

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
    let cap = route_credit_window(concurrency).saturating_sub(WATCH_ROUTE_HEADROOM);
    let cap = if concurrency == WireConcurrency::ModuleManaged {
        cap.min(MODULE_MANAGED_WATCH_WINDOW)
    } else {
        cap
    };
    max_subscriptions.min(cap)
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

/// The peer's open-rate bucket. It runs on tokio's clock so paused-time tests
/// control it.
struct OpenRateBucket {
    tokens: f64,
    refilled_at: Instant,
    /// The capacity the bucket was last used with.
    burst: u64,
}

impl OpenRateBucket {
    fn full(burst: u64, now: Instant) -> Self {
        Self {
            tokens: burst as f64,
            refilled_at: now,
            burst,
        }
    }

    fn refilled(&self, burst: u64, now: Instant) -> f64 {
        let elapsed = now
            .saturating_duration_since(self.refilled_at)
            .as_secs_f64();
        (self.tokens + elapsed * OPEN_RATE_PER_SECOND).min(burst as f64)
    }

    /// Whether the bucket has refilled to its capacity by `now`, so it holds
    /// exactly what a new bucket would.
    fn is_full(&self, now: Instant) -> bool {
        self.refilled(self.burst, now) >= self.burst as f64
    }

    fn take(&mut self, burst: u64, now: Instant) -> bool {
        self.tokens = self.refilled(burst, now);
        self.refilled_at = now;
        self.burst = burst;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct ReopenCredit {
    module: String,
    op: String,
    expires_at: Instant,
}

#[derive(Default)]
struct PeerLimits {
    /// Created on the peer's first subscribe. The whole entry is forgotten
    /// once it holds nothing a new entry would not (see
    /// [`PeerLimits::is_idle`]).
    bucket: Option<OpenRateBucket>,
    /// Oldest first, so expiry and the size cap both discard from the front.
    reopen_credits: VecDeque<ReopenCredit>,
    /// Pending and open subscriptions across all of the peer's sessions.
    live: u64,
    /// Open watch routes by module. An entry exists from the route's first
    /// admitted subscribe until the route is closed after its last one ended.
    routes: HashMap<String, WatchRouteState>,
}

impl PeerLimits {
    fn expire_reopen_credits(&mut self, now: Instant) {
        while self
            .reopen_credits
            .front()
            .is_some_and(|credit| credit.expires_at <= now)
        {
            self.reopen_credits.pop_front();
        }
    }

    fn take_reopen_credit(&mut self, module: &str, op: &str, now: Instant) -> bool {
        self.expire_reopen_credits(now);
        if let Some(index) = self
            .reopen_credits
            .iter()
            .position(|credit| credit.module == module && credit.op == op)
        {
            self.reopen_credits.remove(index);
            true
        } else {
            false
        }
    }

    /// A peer with no watches, routes or credits and a full bucket behaves
    /// like a missing entry. Forgetting it resets none of its limits.
    fn is_idle(&mut self, now: Instant) -> bool {
        self.expire_reopen_credits(now);
        self.live == 0
            && self.routes.is_empty()
            && self.reopen_credits.is_empty()
            && self
                .bucket
                .as_ref()
                .is_none_or(|bucket| bucket.is_full(now))
    }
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
    opened_routes: Arc<OpenedWatchRoutes>,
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

    fn peer_entry<'a>(
        peers: &'a mut HashMap<String, PeerLimits>,
        peer_fp: &str,
        now: Instant,
    ) -> &'a mut PeerLimits {
        if !peers.contains_key(peer_fp) {
            // A new entry is the only way the map grows, so forgetting idle
            // peers here leaves only the peers whose limits still have state.
            peers.retain(|_, peer| !peer.is_idle(now));
        }
        peers.entry(peer_fp.to_string()).or_default()
    }

    /// Take a matching reopen credit or one token, even if a later check refuses the subscribe.
    fn take_open_budget(
        &self,
        peer_fp: &str,
        module: &str,
        op: &str,
        max_subscriptions: u64,
        now: Instant,
    ) -> bool {
        let mut peers = self.lock();
        let peer = Self::peer_entry(&mut peers, peer_fp, now);
        let burst = open_rate_burst(max_subscriptions);
        peer.take_reopen_credit(module, op, now)
            || peer
                .bucket
                .get_or_insert_with(|| OpenRateBucket::full(burst, now))
                .take(burst, now)
    }

    fn record_reopen_credit(&self, peer_fp: &str, module: &str, op: &str, max_subscriptions: u64) {
        let mut peers = self.lock();
        let now = Instant::now();
        let peer = Self::peer_entry(&mut peers, peer_fp, now);
        peer.expire_reopen_credits(now);
        // Only a watch that opened and was lost with its session earns a credit.
        // A reconnect can replace those watches one for one, but every open
        // still needs a live slot and every subscribe without a match costs a token.
        peer.reopen_credits.push_back(ReopenCredit {
            module: module.to_string(),
            op: op.to_string(),
            expires_at: now + REOPEN_CREDIT_TTL,
        });
        while peer.reopen_credits.len() as u64 > max_subscriptions {
            peer.reopen_credits.pop_front();
        }
    }

    /// Empty the token bucket without spending any reopen credits.
    #[cfg(test)]
    pub(crate) fn empty_bucket_for_test(&self, peer_fp: &str, max_subscriptions: u64) {
        let mut peers = self.lock();
        let now = Instant::now();
        let mut bucket = OpenRateBucket::full(open_rate_burst(max_subscriptions), now);
        bucket.tokens = 0.0;
        Self::peer_entry(&mut peers, peer_fp, now).bucket = Some(bucket);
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

    /// How many peers the limits currently keep an entry for.
    #[cfg(test)]
    pub(crate) fn tracked_peers(&self) -> usize {
        self.lock().len()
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
    /// The SDK's event buffer for this subscription filled because callosum
    /// did not take the events in time.
    Backpressure,
    /// Anything else after `open`: route loss, connection loss, the SDK
    /// rejecting the subscription on a reconnect, the consumer going away.
    Lost(String),
}

/// A held subscription on a local module.
#[async_trait::async_trait]
pub(crate) trait ModuleWatch: Send + 'static {
    fn relay_queue_bytes(&self) -> usize {
        RELAY_QUEUE_BYTES
    }
    /// Cancel the held request, freeing its route credit.
    fn unsubscribe(&mut self);
    /// Cancel it because the connection to the device was lost, so the device
    /// may never have read the last notices.
    fn session_lost(&mut self) {
        self.unsubscribe();
    }
    /// The module's next notice body, in the order it sent them. `None` once
    /// the module side ended; every notice sent before the end comes first.
    async fn next(&mut self) -> Option<Vec<u8>>;
    /// How the module side ended. Await it after [`ModuleWatch::next`]
    /// returned `None`.
    async fn closed(&mut self) -> ModuleWatchEnd;
}

/// The peer's watch routes to local modules.
#[async_trait::async_trait]
pub(crate) trait WatchRoutes: Send + Sync + 'static {
    fn supports_target_pins(&self) -> bool {
        false
    }

    fn permits_module(&self, module: &str) -> bool {
        !fed_core::profile::CONSUMED_SERVICES.contains(&module)
    }

    fn permits_presence_watch(&self) -> bool {
        false
    }

    /// While a confirmation only this device can give is open, a future that
    /// resolves once none is. `None` when none is open now.
    fn device_requests_settled(&self) -> Option<BoxFuture<'static, ()>> {
        None
    }

    /// Open using the requested class, returning the class actually bound.
    /// Production routes derive it from their live bind identity instead of
    /// assuming the caller's earlier authority read is still current.
    /// Send `request` to the module's management surface as a held
    /// subscription on the peer's watch route. `Ok` means the request was
    /// delivered; a module that refuses it answers on the returned watch.
    async fn subscribe(
        &self,
        module: &str,
        op: &str,
        request: Vec<u8>,
        device_class: Option<&'static str>,
    ) -> Result<(Box<dyn ModuleWatch>, Option<&'static str>), String>;
    /// The relay owns the acceptance clock and logs after its open reply. Direct
    /// route users can still subscribe without supplying a relay timing record.
    #[allow(clippy::too_many_arguments)]
    async fn subscribe_timed(
        &self,
        module: &str,
        op: &str,
        request: Vec<u8>,
        device_class: Option<&'static str>,
        fence: Option<&crate::runtime::DeclarationFence>,
        _target_pin: Option<subc_control::RouteTargetPin>,
        cancelled: &CancellationToken,
        _timings: &mut crate::subc::PeerDispatchTimings,
    ) -> Result<(Box<dyn ModuleWatch>, Option<&'static str>), String> {
        if fence.is_some() {
            return Err(FED_TARGET_UNAVAILABLE.to_string());
        }
        if cancelled.is_cancelled() {
            return Err(FED_CANCELLED.to_string());
        }
        self.subscribe(module, op, request, device_class).await
    }
    /// Close the peer's watch route to this module; its last subscription ended.
    async fn close_route(&self, module: &str);
}

fn is_presence_watch(module: &str, op: &str) -> bool {
    module == crate::consent_key::MODULE && op == crate::presence::WATCH
}

/// The production watch routes: one shared consumer, with the peer's watch
/// bind identity.
pub(crate) struct PeerWatchRoutes {
    peer_max_body_bytes: u64,
    /// Whether our hello on this session listed `presence-marks-v1`.
    presence_marks: bool,
    federated_peer: Option<fed_core::identity::PublicKey>,
    pairing_counter: Option<u64>,
    dispatch: Arc<ConsumerDispatchShared>,
    identity: Arc<dyn Fn() -> BindIdentity + Send + Sync>,
    release_proof: Option<Arc<crate::runtime::ReleaseProof>>,
    opened: Arc<OpenedWatchRoutes>,
}

/// Bind keys outlive the session that used them: any session of the same peer
/// can own the last slot and have to close all routes for that module.
type OpenedWatchRoutes = StdMutex<HashMap<(Option<PublicKey>, String), Vec<OpenedWatchRoute>>>;

struct BudgetedWatch {
    inner: Box<dyn ModuleWatch>,
    _prepared: crate::forwarder::PreparedDispatch,
}

#[async_trait::async_trait]
impl ModuleWatch for BudgetedWatch {
    fn unsubscribe(&mut self) {
        self.inner.unsubscribe();
    }
    async fn next(&mut self) -> Option<Vec<u8>> {
        self.inner.next().await
    }
    async fn closed(&mut self) -> ModuleWatchEnd {
        let end = self.inner.closed().await;
        self._prepared = crate::forwarder::PreparedDispatch::default();
        end
    }
}

#[derive(Clone, PartialEq, Eq)]
struct OpenedWatchRoute {
    identity: BindIdentity,
    scope: Option<subc_protocol::scope::ScopeSelector>,
    target_pin: Option<subc_control::RouteTargetPin>,
}

impl PeerWatchRoutes {
    pub(crate) fn new(
        dispatch: Arc<ConsumerDispatchShared>,
        identity: Arc<dyn Fn() -> BindIdentity + Send + Sync>,
    ) -> Self {
        Self {
            federated_peer: None,
            pairing_counter: None,
            peer_max_body_bytes: fed_core::profile::DEFAULT_MAX_BODY_BYTES,
            presence_marks: false,
            dispatch,
            identity,
            release_proof: None,
            opened: Arc::default(),
        }
    }

    pub(crate) fn with_federated_peer(mut self, peer: fed_core::identity::PublicKey) -> Self {
        self.federated_peer = Some(peer);
        self
    }

    pub(crate) fn with_release_proof(mut self, proof: &Arc<crate::runtime::ReleaseProof>) -> Self {
        self.release_proof = Some(Arc::clone(proof));
        self
    }

    pub(crate) fn with_pairing_counter(mut self, counter: Option<u64>) -> Self {
        self.pairing_counter = counter;
        self
    }

    pub(crate) fn with_peer_max_body_bytes(mut self, cap: u64) -> Self {
        self.peer_max_body_bytes = cap;
        self
    }

    pub(crate) fn with_presence_marks(mut self, announced: bool) -> Self {
        self.presence_marks = announced;
        self
    }

    pub(crate) fn with_shared_memo(mut self, limits: &SubscriptionLimits) -> Self {
        debug_assert!(self.federated_peer.is_some());
        self.opened = Arc::clone(&limits.opened_routes);
        self
    }

    fn remember_route(&self, module: &str, route: OpenedWatchRoute) {
        let mut opened = self
            .opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let routes = opened
            .entry((self.federated_peer, module.to_string()))
            .or_default();
        if !routes.contains(&route) {
            routes.push(route);
        }
    }

    /// The binds one module's watch route opened with, oldest first, so a
    /// test can check that a rebind retains every bind until the idle close.
    #[cfg(test)]
    pub(crate) fn opened_identities(&self, module: &str) -> Vec<BindIdentity> {
        self.opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&(self.federated_peer, module.to_string()))
            .map(|routes| routes.iter().map(|route| route.identity.clone()).collect())
            .unwrap_or_default()
    }
}

#[async_trait::async_trait]
impl WatchRoutes for PeerWatchRoutes {
    fn supports_target_pins(&self) -> bool {
        self.dispatch.supports_target_pins()
    }

    fn permits_module(&self, module: &str) -> bool {
        crate::subc::peer_route_permits_module(module, &(self.identity)())
    }

    fn permits_presence_watch(&self) -> bool {
        self.federated_peer.is_some()
            && self.dispatch.presence().is_some()
            && crate::consent_key::approval_identity_admits(
                &(self.identity)(),
                crate::presence::WATCH,
            )
    }

    fn device_requests_settled(&self) -> Option<BoxFuture<'static, ()>> {
        self.dispatch
            .presence()?
            .device_requests_settled(self.federated_peer?, self.pairing_counter?)
    }

    async fn subscribe(
        &self,
        module: &str,
        op: &str,
        request: Vec<u8>,
        _device_class: Option<&'static str>,
    ) -> Result<(Box<dyn ModuleWatch>, Option<&'static str>), String> {
        let mut timings = crate::subc::PeerDispatchTimings::new();
        let outcome = self
            .subscribe_timed(
                module,
                op,
                request,
                _device_class,
                None,
                None,
                &CancellationToken::new(),
                &mut timings,
            )
            .await;
        timings.log(
            "watch open",
            module,
            op,
            crate::forwarder::CallSurfaceKind::Management,
            self.federated_peer,
        );
        outcome
    }
    #[allow(clippy::too_many_arguments)]
    async fn subscribe_timed(
        &self,
        module: &str,
        op: &str,
        request: Vec<u8>,
        _device_class: Option<&'static str>,
        fence: Option<&crate::runtime::DeclarationFence>,
        target_pin: Option<subc_control::RouteTargetPin>,
        cancelled: &CancellationToken,
        timings: &mut crate::subc::PeerDispatchTimings,
    ) -> Result<(Box<dyn ModuleWatch>, Option<&'static str>), String> {
        let identity = (self.identity)();
        if is_presence_watch(module, op) {
            let (Some(peer), Some(presence)) = (self.federated_peer, self.dispatch.presence())
            else {
                return Err(FED_NOT_EXPOSED.into());
            };
            if !crate::consent_key::approval_identity_admits(&identity, crate::presence::WATCH) {
                return Err(FED_NOT_EXPOSED.into());
            }
            let class = if identity.harness.starts_with("fed-app:") {
                "app"
            } else {
                "phone"
            };
            let call: serde_json::Value =
                serde_json::from_slice(&request).map_err(|_| FED_BAD_CALL)?;
            let options = crate::presence::watch_params(
                &call["params"],
                self.peer_max_body_bytes,
                self.presence_marks,
            );
            return presence
                .watch_opts(peer, self.pairing_counter, options)
                .await
                .map(|watch| (watch, Some(class)))
                .map_err(str::to_owned);
        }
        if !crate::subc::peer_route_permits_module(module, &identity) {
            return Err(FED_NOT_EXPOSED.to_string());
        }
        let device_class = match identity.harness.split_once(':').map(|(stamp, _)| stamp) {
            Some("fed-phone") => Some("phone"),
            Some("fed-sim") => Some("sim"),
            Some("fed-app") => Some("app"),
            Some("fed-computer") => Some("computer"),
            _ => None,
        };
        let prepared = match (self.federated_peer, self.dispatch.federated_scopes.get()) {
            (Some(peer), Some(scopes)) => cancelled
                .run_until_cancelled(scopes.prepare_watch(
                    peer,
                    module,
                    identity.clone(),
                    target_pin.as_ref(),
                    timings,
                ))
                .await
                .ok_or(FED_CANCELLED)?
                .map_err(str::to_owned)?,
            _ => crate::forwarder::PreparedDispatch::default(),
        };
        let scope = prepared.selector.clone();
        self.remember_route(
            module,
            OpenedWatchRoute {
                identity: identity.clone(),
                scope: scope.clone(),
                target_pin: target_pin.clone(),
            },
        );
        if cancelled.is_cancelled() {
            return Err(FED_CANCELLED.to_string());
        }
        let watch = self
            .dispatch
            .subscribe_management(
                module,
                identity,
                request,
                scope,
                target_pin,
                fence.map(|fence| {
                    fence.for_session(
                        self.release_proof
                            .as_ref()
                            .map_or_else(Default::default, |proof| proof.level()),
                    )
                }),
                cancelled,
                timings,
            )
            .await?;
        Ok((
            Box::new(BudgetedWatch {
                inner: watch,
                _prepared: prepared,
            }) as Box<dyn ModuleWatch>,
            device_class,
        ))
    }

    async fn close_route(&self, module: &str) {
        let routes = self
            .opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&(self.federated_peer, module.to_string()))
            .unwrap_or_default();
        for route in routes {
            let closed = self
                .dispatch
                .close_management_route(
                    module,
                    route.identity.clone(),
                    route.scope.clone(),
                    route.target_pin.clone(),
                )
                .await;
            if !closed {
                self.remember_route(module, route);
            }
        }
    }
}

/// The session's send paths, for the frames this file writes.
#[async_trait::async_trait]
pub(crate) trait SubscriptionWire: Send + Sync + 'static {
    /// Queue a frame on the main send path, which carries every frame but
    /// notices.
    async fn send(&self, header: FedHeader, body: Vec<u8>);
    /// The notice producer for one subscription id.
    fn notice_lane(&self, id: u64) -> Arc<dyn NoticeLane>;
    #[cfg(test)]
    async fn wait_notice_capacity(&self) -> bool {
        std::future::pending().await
    }
    #[cfg(not(test))]
    async fn wait_notice_capacity(&self) -> bool;
}

#[async_trait::async_trait]
impl SubscriptionWire for SessionHandle {
    async fn send(&self, header: FedHeader, body: Vec<u8>) {
        let header_json = fed_core::frame::subscription_header(&header)
            .expect("serving-side subscription headers are valid");
        // A closed session carries no frames; its subscriptions end without one.
        let _ = SessionHandle::send(self, OutboundFrame { header_json, body }).await;
    }

    fn notice_lane(&self, id: u64) -> Arc<dyn NoticeLane> {
        Arc::new(SessionHandle::notice_lane(self, id))
    }

    async fn wait_notice_capacity(&self) -> bool {
        SessionHandle::wait_notice_capacity(self).await.is_ok()
    }
}

/// One subscription's share of the session's notice lane: a few slots
/// shared by every subscription of the session, written only when the main
/// send path is idle.
pub(crate) trait NoticeLane: Send + Sync + 'static {
    /// Queue one notice without waiting. The receipt resolves once the notice
    /// is written, and is dropped unresolved if the notice was discarded or
    /// the session closed. A full lane hands the body back.
    fn try_send(&self, body: Vec<u8>) -> Result<oneshot::Receiver<()>, NoticeSendError>;
    /// Discard this id's queued notices and refuse later ones. Called before
    /// a non-draining `end` is queued, so no notice follows it.
    fn discard(&self);
}

impl NoticeLane for SubscriptionNoticeLane {
    fn try_send(&self, body: Vec<u8>) -> Result<oneshot::Receiver<()>, NoticeSendError> {
        SubscriptionNoticeLane::try_send(self, body)
    }

    fn discard(&self) {
        SubscriptionNoticeLane::discard(self);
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
    /// The error is the refusal to send: `fed_target_unavailable` while the
    /// module's sharing is unavailable, `fed_not_exposed` otherwise.
    fn still_exposed(
        &self,
        peer: &Peer,
        module: &str,
        op: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> Result<(), &'static str>;
    /// The peer's membership no longer admits new work, though the session
    /// may stay up to let admitted work finish (a soft membership downgrade).
    fn membership_refused(&self) -> bool;
    /// The peer's device class, which stamps the watch route's harness and so
    /// decides which device-class rules the module applies.
    fn device_class(&self) -> Option<&'static str>;
    /// The session can no longer carry frames, or is being torn down without
    /// a terminal: a tombstone, a hard fence, or a replaced session.
    /// Subscriptions then end with `session_closed` when the session closes,
    /// never with a frame.
    fn session_gone(&self) -> bool;
    /// A future that resolves at the next authority change. It is registered
    /// when this returns, so a change made before it is awaited still wakes it.
    fn changed(&self) -> BoxFuture<'_, ()>;
}

/// A subscription the module accepted and the peer was told is open. It owns
/// the module side (through its watcher task) and the limit slot until
/// [`ServedSubscription::release`] gives both back, and it holds the notices
/// the module sent that are not written yet.
pub(crate) struct ServedSubscription {
    id: u64,
    module: String,
    op: String,
    /// The peer's device class when the subscription opened. A later change
    /// means the module would now apply different device-class rules.
    device_class: Option<&'static str>,
    declaration_fence: Option<crate::runtime::DeclarationFence>,
    opened_at: Instant,
    held: StdMutex<Option<HeldSubscription>>,
    lane: Arc<dyn NoticeLane>,
    relay_queue_bytes: usize,
    queue: StdMutex<RelayQueue>,
    /// Woken whenever the relay queue or the lane count shrinks, for an end
    /// that waits for this subscription's notices to be written.
    drained: Notify,
    /// The relayed module error body, set when the module ended with an Error
    /// frame and sent only if `module_error` is the reason that wins.
    module_error: StdMutex<Option<Vec<u8>>>,
    /// This subscription's place in the peer's live count in health, given
    /// back with the reason it ended.
    live_count: StdMutex<Option<LiveCount>>,
    /// Set when a later trigger takes over an end that was waiting for its
    /// notices to be written: the reason that end reports instead.
    overridden: StdMutex<Option<String>>,
}

/// One open subscription counted live in the peer's health. Every opened
/// subscription normally ends through [`SubscriptionRelay::end`], which gives
/// the count back with its reason. Should a subscription be dropped without
/// that, for example with a relay that was dropped without
/// [`SubscriptionRelay::close_session`], the count is given back here as
/// `session_closed`, so health never keeps counting a subscription that is
/// gone.
struct LiveCount {
    health: Arc<HealthState>,
    peer_key: PublicKey,
    counted: bool,
}

impl LiveCount {
    fn open(health: Arc<HealthState>, peer_key: PublicKey) -> Self {
        health.subscription_opened_for_peer(peer_key);
        Self {
            health,
            peer_key,
            counted: true,
        }
    }

    fn ended(mut self, reason: &str) {
        self.counted = false;
        self.health
            .subscription_ended_for_peer(self.peer_key, reason);
    }
}

impl Drop for LiveCount {
    fn drop(&mut self) {
        if self.counted {
            self.health
                .subscription_ended_for_peer(self.peer_key, END_SESSION_CLOSED);
        }
    }
}

/// One subscription's notices that are not written yet.
#[derive(Default)]
struct RelayQueue {
    /// Notices not yet handed to the session's lane, oldest first.
    notices: VecDeque<Vec<u8>>,
    bytes: usize,
    /// Notices handed to the lane whose write has not settled.
    in_lane: usize,
    /// Listed in the relay's ready ring.
    ready: bool,
    /// Ending without its backlog: queued notices were dropped and later ones
    /// are not accepted.
    discarded: bool,
}

struct HeldSubscription {
    /// Asks the watcher task to unsubscribe the module side. Dropping it also
    /// makes the watcher unsubscribe.
    stop: oneshot::Sender<Stop>,
    _slot: SubscriptionSlot,
}

struct Stop {
    /// Told once the module side is unsubscribed.
    done: oneshot::Sender<()>,
    session_lost: bool,
}

type StopRequest = oneshot::Receiver<Stop>;

impl ServedSubscription {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: u64,
        module: String,
        op: String,
        device_class: Option<&'static str>,
        declaration_fence: Option<crate::runtime::DeclarationFence>,
        slot: SubscriptionSlot,
        lane: Arc<dyn NoticeLane>,
        live_count: LiveCount,
        relay_queue_bytes: usize,
    ) -> (Arc<Self>, StopRequest) {
        let (stop, stop_rx) = oneshot::channel();
        let served = Arc::new(Self {
            id,
            module,
            op,
            device_class,
            declaration_fence,
            opened_at: Instant::now(),
            held: StdMutex::new(Some(HeldSubscription { stop, _slot: slot })),
            lane,
            relay_queue_bytes,
            queue: StdMutex::new(RelayQueue::default()),
            drained: Notify::new(),
            module_error: StdMutex::new(None),
            live_count: StdMutex::new(Some(live_count)),
            overridden: StdMutex::new(None),
        });
        (served, stop_rx)
    }

    /// Take this subscription off the peer's live count in health, counting
    /// `reason` as how it ended. Only the first call counts.
    fn count_ended(&self, reason: &str) {
        let live_count = self
            .live_count
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(live_count) = live_count {
            live_count.ended(reason);
        }
    }

    fn queue(&self) -> MutexGuard<'_, RelayQueue> {
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Unsubscribe the module side first, which frees its route credit, then
    /// give back the limit slot. True only for the first call.
    async fn release(&self, session_lost: bool) -> bool {
        let held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(held) = held else {
            return false;
        };
        let HeldSubscription { stop, _slot: slot } = held;
        let (done, unsubscribed) = oneshot::channel();
        if stop.send(Stop { done, session_lost }).is_ok() {
            // An error means the watcher already saw the module end first.
            let _ = unsubscribed.await;
        }
        drop(slot);
        true
    }

    /// Drop every notice not written yet and refuse later ones, so none can
    /// follow the `end` that is about to be queued. A notice the session has
    /// already started writing still finishes first.
    fn discard(&self) {
        {
            let mut queue = self.queue();
            queue.discarded = true;
            queue.notices.clear();
            queue.bytes = 0;
        }
        self.lane.discard();
        self.drained.notify_waiters();
    }

    /// One of this subscription's laned notices was written or dropped.
    fn left_lane(&self) {
        self.queue().in_lane -= 1;
        self.drained.notify_waiters();
    }

    /// Wait until every notice this subscription queued has been written, or
    /// dropped because the session closed or its backlog was discarded. False
    /// when notices are still waiting but none of them was written or dropped
    /// for `stall`: a slow phone that keeps taking notices never runs into it.
    async fn wait_drained(&self, stall: Duration) -> bool {
        loop {
            let drained = self.drained.notified();
            tokio::pin!(drained);
            drained.as_mut().enable();
            {
                let queue = self.queue();
                if queue.discarded || (queue.notices.is_empty() && queue.in_lane == 0) {
                    return true;
                }
            }
            if tokio::time::timeout(stall, drained).await.is_err() {
                return false;
            }
        }
    }
}

/// Watch the module side: queue each notice it sends, until the module ends
/// the subscription, the subscription is released, or a notice does not fit
/// in the relay queue. The relay and the subscription are held weakly so a
/// closed session is not kept alive.
fn spawn_watcher(
    relay: Weak<SubscriptionRelay>,
    served: Weak<ServedSubscription>,
    id: u64,
    mut watch: Box<dyn ModuleWatch>,
    mut stop: StopRequest,
) {
    tokio::spawn(async move {
        // A release asked the module side to stop: unsubscribe it, then
        // acknowledge so the release can go on to queue `end`.
        fn stopped(
            mut watch: Box<dyn ModuleWatch>,
            request: Result<Stop, oneshot::error::RecvError>,
        ) {
            if request.as_ref().is_ok_and(|stop| stop.session_lost) {
                watch.session_lost();
            } else {
                watch.unsubscribe();
            }
            drop(watch);
            if let Ok(stop) = request {
                let _ = stop.done.send(());
            }
        }
        let end = loop {
            let notice = tokio::select! {
                biased;
                request = &mut stop => return stopped(watch, request),
                notice = watch.next() => notice,
            };
            let Some(body) = notice else {
                // Every notice the module sent is queued; now learn how it
                // ended.
                let end = tokio::select! {
                    biased;
                    request = &mut stop => return stopped(watch, request),
                    end = watch.closed() => end,
                };
                break Some(end);
            };
            let queued = match (relay.upgrade(), served.upgrade()) {
                (Some(relay), Some(served)) => relay.push_notice(&served, body),
                // The session's relay is gone and drops the subscription
                // with it; nothing is written.
                _ => true,
            };
            if !queued {
                // Fell behind: free the module's route credit now, before
                // the subscription ends `lagged`.
                watch.unsubscribe();
                break None;
            }
        };
        // A release racing this end must not wait for an acknowledgement
        // from this task, which is no longer listening.
        drop(stop);
        drop(watch);
        if let Some(relay) = relay.upgrade() {
            match end {
                Some(end) => relay.module_ended(id, end).await,
                None => {
                    relay.end(id, END_LAGGED).await;
                }
            }
        }
    });
}

enum Entry {
    /// Admitted, but not yet handed to the opening path. Removing the entry
    /// returns its limits even if dispatch is still waiting for the route.
    Pending {
        module: String,
        op: String,
        _cancel_on_drop: DropGuard,
        slot: SubscriptionSlot,
    },
    /// Accepted and rechecked; `open` is being recorded and sent. `ending` is
    /// the first end trigger that arrived meanwhile; the opening task ends the
    /// subscription with it right after `open`.
    Opening {
        ending: Option<&'static str>,
        presence_watch: bool,
    },
    Open(Arc<ServedSubscription>),
    /// The module ended the subscription itself (`completed` or
    /// `module_error`) and its last notices are still being written before
    /// `end`. It stays here so a trigger that would end an open subscription
    /// (a revocation, a rotation, the session closing) still applies: that
    /// trigger discards the backlog and its reason is the one sent.
    Draining(Arc<ServedSubscription>),
}

/// Everything a session's [`SubscriptionRelay`] is built from.
pub(crate) struct RelayParts {
    pub peer: Arc<Peer>,
    /// The peer's hello incarnation, recorded in audit rows.
    pub incarnation: String,
    /// The peer's advertised `max_body_bytes`: no frame body may exceed it.
    pub peer_max_body_bytes: u64,
    pub wire: Arc<dyn SubscriptionWire>,
    pub store: Arc<FedStore>,
    pub authority: Arc<dyn SubscriptionAuthority>,
    pub drain: Arc<ServingDrain>,
    pub catalog: watch::Receiver<CatalogWatchValue>,
    pub limits: Arc<SubscriptionLimits>,
    /// Where the peer's live subscriptions and notable end reasons are
    /// counted, under `peers.<peer name>`.
    pub health: Arc<HealthState>,
    pub routes: Arc<dyn WatchRoutes>,
}

struct Admitted {
    request: Vec<u8>,
    slot: SubscriptionSlot,
    snapshot: DispatchAuthoritySnapshot,
    target_pin: Option<subc_control::RouteTargetPin>,
}

struct PendingDispatch {
    request: Vec<u8>,
    route_lock: Arc<RwLock<()>>,
    snapshot: DispatchAuthoritySnapshot,
    cancelled: CancellationToken,
    target_pin: Option<subc_control::RouteTargetPin>,
}

/// Open subscriptions with notices waiting for a lane slot, in the order the
/// pump serves them.
#[derive(Default)]
struct LaneState {
    ready: VecDeque<Arc<ServedSubscription>>,
    /// The session is closed: no notice can be written any more.
    closed: bool,
}

/// One session's subscriptions, from `subscribe` to their single terminal.
pub(crate) struct SubscriptionRelay {
    peer: Arc<Peer>,
    peer_fp: String,
    incarnation: String,
    peer_max_body_bytes: u64,
    wire: Arc<dyn SubscriptionWire>,
    store: Arc<FedStore>,
    authority: Arc<dyn SubscriptionAuthority>,
    drain: Arc<ServingDrain>,
    catalog: watch::Receiver<CatalogWatchValue>,
    limits: Arc<SubscriptionLimits>,
    health: Arc<HealthState>,
    routes: Arc<dyn WatchRoutes>,
    own_declared_operations: Option<declared_operations::OwnDeclaredOperations>,
    batch_offers: std::sync::OnceLock<crate::remote_pairing_batch::PeerOffers>,
    entries: StdMutex<HashMap<u64, Entry>>,
    /// Set when every subscription of the session was ended together (key
    /// rotation, the daemon's drain, or the session closing). No subscription
    /// opens after that. Only changed with `entries` locked.
    closing: AtomicBool,
    /// Set before the subscriptions end with `session_closed` when neither
    /// side chose to close the session.
    session_lost: AtomicBool,
    lane: StdMutex<LaneState>,
    lane_wake: Arc<Notify>,
    /// Refusals decided while handling an inbound frame, written in order by
    /// their own task so the session's frame loop never waits for an audit
    /// row (see [`run_refusals`]).
    refusals: mpsc::Sender<RefusalJob>,
    /// Stops this relay's background tasks when it is dropped.
    shutdown: CancellationToken,
}

impl Drop for SubscriptionRelay {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl SubscriptionRelay {
    /// Build the relay and start its two background tasks: the notice pump,
    /// and the watcher that ends subscriptions when the peer's authority, the
    /// local catalog or the daemon's drain notice says they must end.
    pub(crate) fn new(
        parts: RelayParts,
        own_declared_operations: Option<declared_operations::OwnDeclaredOperations>,
    ) -> Arc<Self> {
        let (refusals, refusal_jobs) = mpsc::channel(REFUSAL_QUEUE);
        let relay = Arc::new(Self {
            peer_fp: parts.peer.public_key.fingerprint(),
            peer: parts.peer,
            incarnation: parts.incarnation,
            peer_max_body_bytes: parts.peer_max_body_bytes,
            wire: parts.wire,
            store: parts.store,
            authority: parts.authority,
            drain: parts.drain,
            catalog: parts.catalog,
            limits: parts.limits,
            health: parts.health,
            routes: parts.routes,
            own_declared_operations,
            batch_offers: std::sync::OnceLock::new(),
            entries: StdMutex::new(HashMap::new()),
            closing: AtomicBool::new(false),
            session_lost: AtomicBool::new(false),
            lane: StdMutex::new(LaneState::default()),
            lane_wake: Arc::new(Notify::new()),
            refusals,
            shutdown: CancellationToken::new(),
        });
        tokio::spawn(run_refusals(Arc::downgrade(&relay), refusal_jobs));
        tokio::spawn(run_notice_pump(
            Arc::downgrade(&relay),
            Arc::clone(&relay.lane_wake),
            relay.shutdown.clone(),
        ));
        tokio::spawn(watch_authority(
            Arc::downgrade(&relay),
            Arc::clone(&relay.authority),
            relay.catalog.clone(),
            Arc::clone(&relay.drain),
            relay.shutdown.clone(),
        ));
        relay
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<u64, Entry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn own_declared_watch(
        &self,
        module: &str,
        op: &str,
    ) -> Option<&declared_operations::OwnDeclaredOperations> {
        if op == declared_operations::OWN_WATCH
            && declared_operations::is_own_declared_operation_call(
                module,
                CallSurfaceKind::Management,
                op,
            )
        {
            self.own_declared_operations.as_ref()
        } else {
            None
        }
    }

    pub(crate) fn set_batch_offers(&self, offers: crate::remote_pairing_batch::PeerOffers) {
        let _ = self.batch_offers.set(offers);
    }

    fn is_batch_watch(module: &str, op: &str) -> bool {
        module == "callosum" && op == crate::remote_pairing_batch::OFFER_WATCH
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
        let timings = crate::subc::PeerDispatchTimings::new();
        match self.admit(&module, &op, &body) {
            Err(code) => self.queue_refusal(id, module, op, code).await,
            Ok(admitted) => {
                if self
                    .start_dispatch(id, &module, &op, admitted, timings)
                    .is_none()
                {
                    self.queue_refusal(id, module, op, FED_TARGET_UNAVAILABLE)
                        .await;
                }
            }
        }
    }

    /// Refuse `id` without holding the caller (the session's frame loop) while
    /// the refusal's audit row is written. Refusals are written in the order
    /// they were queued, each row before its frame. The queue is bounded, so a
    /// peer that floods refused subscribes is slowed to the store's pace.
    async fn queue_refusal(&self, id: u64, module: String, op: String, code: &'static str) {
        let job = RefusalJob::Refuse {
            id,
            module,
            op,
            code,
        };
        // The refusal task is gone only if it panicked; refuse inline.
        if let Err(mpsc::error::SendError(RefusalJob::Refuse {
            id,
            module,
            op,
            code,
        })) = self.refusals.send(job).await
        {
            self.refuse(id, &module, &op, code).await;
        }
    }

    /// Wait until every refusal queued so far has been written.
    async fn flush_refusals(&self) {
        let (done, flushed) = oneshot::channel();
        if self.refusals.send(RefusalJob::Flush(done)).await.is_ok() {
            let _ = flushed.await;
        }
    }

    fn start_dispatch(
        self: &Arc<Self>,
        id: u64,
        module: &str,
        op: &str,
        admitted: Admitted,
        timings: crate::subc::PeerDispatchTimings,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let mut entries = self.entries();
        if self.closing.load(Ordering::Acquire) {
            return None;
        }
        let cancelled = CancellationToken::new();
        let dispatch = PendingDispatch {
            request: admitted.request,
            route_lock: Arc::clone(&admitted.slot.route_lock),
            snapshot: admitted.snapshot,
            cancelled: cancelled.clone(),
            target_pin: admitted.target_pin,
        };
        entries.insert(
            id,
            Entry::Pending {
                module: module.to_owned(),
                op: op.to_owned(),
                _cancel_on_drop: cancelled.drop_guard(),
                slot: admitted.slot,
            },
        );
        Some(tokio::spawn(Arc::clone(self).dispatch(
            id,
            module.to_owned(),
            op.to_owned(),
            dispatch,
            timings,
        )))
    }

    /// The admission checks, in order; the first failure answers:
    ///
    /// 1. the peer is verified (`fed_not_exposed`);
    /// 2. the membership gate is open, neither a daemon drain nor a rotation
    ///    drain is under way, and this session's subscriptions were not all
    ///    ended for one of those or for the session closing
    ///    (`fed_target_unavailable`);
    /// 3. the peer has a sharing approval for the module whose switches are
    ///    not known yet, because the module has not registered or published
    ///    its sharing declaration since startup (`fed_target_unavailable`);
    ///    never-federate operations skip this and are refused at check 7;
    /// 4. the module is configured for the peer (`fed_unknown_module`);
    /// 5. a local catalog is held and lists the module (`fed_target_unavailable`);
    /// 6. exposure is determinate (`fed_target_unavailable`);
    /// 7. the operation is exposed and not on the never-federate list
    ///    (`fed_not_exposed`);
    /// 8. the operation is a watch (`fed_not_exposed`);
    /// 9. the module is not serial (`fed_not_exposed`);
    /// 10. a non-empty body is one strict-JSON value (`fed_bad_call`); an empty
    ///     body is valid;
    /// 11. a matching reopen credit or open-rate token was available and the
    ///     peer and route are under their caps (`fed_subscription_limit`).
    ///
    /// Check 12, delivering the request to the module
    /// (`fed_target_unavailable`), happens in
    /// [`SubscriptionRelay::dispatch`].
    fn admit(&self, module: &str, op: &str, body: &[u8]) -> Result<Admitted, &'static str> {
        let snapshot = self.authority.snapshot();
        if !snapshot.effective_verified {
            return Err(FED_NOT_EXPOSED);
        }
        // Taken now, so a subscribe refused by a later check still costs a
        // credit or token; availability is checked at the limits check.
        // The session's own peer settings are the right source for the cap:
        // its hello announced this value, and a profile reload that changes
        // it is not applied to a running daemon (it reports the profile as
        // needing a restart), so no newer value exists to read.
        let max_subscriptions = self.peer.max_subscriptions;
        let has_open_budget = self.limits.take_open_budget(
            &self.peer_fp,
            module,
            op,
            max_subscriptions,
            Instant::now(),
        );
        if !self.authority.serving_gate_open() || self.drain.is_draining() {
            return Err(FED_TARGET_UNAVAILABLE);
        }
        // Set just before the rotation drain or the session close is visible
        // to the gate above, so it closes the gap between the two.
        if self.closing.load(Ordering::Acquire) {
            return Err(FED_TARGET_UNAVAILABLE);
        }
        // No class can watch vault approver operations: only unary calls check the vault hold.
        if !self.routes.permits_module(module)
            || (fed_core::profile::CONSUMED_SERVICES.contains(&module)
                && (fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&op)
                    || self.authority.device_class() != Some("computer")))
        {
            return Err(FED_NOT_EXPOSED);
        }
        let own_watch = self.own_declared_watch(module, op).is_some();
        let batch_watch = Self::is_batch_watch(module, op);
        let presence_watch = is_presence_watch(module, op);
        let builtin_watch = own_watch || batch_watch || presence_watch;
        if (presence_watch && !self.routes.permits_presence_watch())
            || (module == crate::consent_key::MODULE
                && matches!(
                    op,
                    crate::presence::ANSWER | crate::presence::REQUEST_STATUS
                ))
        {
            return Err(FED_NOT_EXPOSED);
        }
        if crate::remote_pairing_batch::offer_operation(module, CallSurfaceKind::Management, op)
            && (!batch_watch
                || self.batch_offers.get().is_none()
                || !crate::remote_pairing_batch::class_admits(snapshot.device_class))
        {
            return Err("fed_not_authorized");
        }
        if declared_operations::is_own_declared_operation_call(
            module,
            CallSurfaceKind::Management,
            op,
        ) && (!own_watch
            || !declared_operations::class_admits_own_call(snapshot.device_class, op))
        {
            return Err(FED_NOT_EXPOSED);
        }
        if !NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&op)
            && !batch_watch
            && (snapshot.module_unavailable(module)
                || (!builtin_watch && snapshot.device_access_pending))
        {
            return Err(FED_TARGET_UNAVAILABLE);
        }
        let static_expose = &snapshot.static_expose;
        let org_grant = snapshot.org_grant_exposure.as_deref();
        let declared = snapshot
            .declaration_fence(module, crate::forwarder::CallSurfaceKind::Management, op)
            .is_some();
        let restart_refusal = || {
            snapshot.restart_offer_refusal(&self.peer, CallSurfaceKind::Management, module, op)
                && self.catalog.borrow().as_ref().is_some_and(|result| {
                    result.as_ref().ok().is_some_and(|catalog| {
                        catalog.modules.iter().any(|local| {
                            local.module_id == module
                                && local.is_watch_operation(op)
                                && local.management_concurrency != WireConcurrency::Serial
                        })
                    })
                })
        };
        if !builtin_watch
            && !declared
            && !NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&op)
            && snapshot.declaration_unread(module)
            && !self
                .peer
                .exposes_operation(module, op, true, static_expose, org_grant)
            && self.catalog.borrow().as_ref().is_some_and(|result| {
                result.as_ref().ok().is_some_and(|catalog| {
                    catalog
                        .modules
                        .iter()
                        .any(|local| local.module_id == module && local.is_watch_operation(op))
                })
            })
        {
            return Err(FED_TARGET_UNAVAILABLE);
        }
        // A module named by either the static profile or the org grant is
        // configured. An org grant of `Some([])` therefore leaves a statically
        // exposed module configured, and the exposure check refuses it.
        if !builtin_watch
            && !declared
            && !self
                .peer
                .configured_module(module, static_expose, org_grant)
            && !self.peer.configured_module(module, static_expose, None)
        {
            return Err(if restart_refusal() {
                FED_TARGET_UNAVAILABLE
            } else {
                FED_UNKNOWN_MODULE
            });
        }
        let pin_required = !builtin_watch && self.routes.supports_target_pins();
        let (concurrency, is_watch, target_pin) = if builtin_watch {
            (WireConcurrency::ModuleManaged, true, None)
        } else {
            let catalog = self.catalog.borrow();
            let Some(Ok(catalog)) = catalog.as_ref() else {
                return Err(FED_TARGET_UNAVAILABLE);
            };
            if snapshot
                .declaration_only_fence(
                    &self.peer,
                    module,
                    crate::forwarder::CallSurfaceKind::Management,
                    op,
                )
                .is_some_and(|fence| !fence.matches_catalog(catalog, module))
            {
                return Err(FED_TARGET_UNAVAILABLE);
            }
            let Some(local) = catalog
                .modules
                .iter()
                .find(|local| local.module_id == module)
            else {
                return Err(FED_TARGET_UNAVAILABLE);
            };
            (
                local.management_concurrency,
                local.is_watch_operation(op),
                pin_required.then(|| catalog.target_pin(module)).flatten(),
            )
        };
        if snapshot.exposure_indeterminate && !batch_watch {
            return Err(FED_TARGET_UNAVAILABLE);
        }
        if NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&op)
            || (!builtin_watch
                && !declared
                && !snapshot.profile_grants(&self.peer, CallSurfaceKind::Management, module, op))
        {
            return Err(if restart_refusal() {
                FED_TARGET_UNAVAILABLE
            } else {
                FED_NOT_EXPOSED
            });
        }
        if !is_watch {
            return Err(FED_NOT_EXPOSED);
        }
        // A watch has no effect ledger. Keep unpinned watches working on an
        // older daemon, but never open an unpinnable target on a capable one.
        if pin_required && target_pin.is_none() {
            return Err(FED_TARGET_UNAVAILABLE);
        }
        // One held watch would take a serial module's only route credit.
        if concurrency == WireConcurrency::Serial {
            return Err(FED_NOT_EXPOSED);
        }
        let request = module_request(op, body).ok_or(FED_BAD_CALL)?;
        if batch_watch {
            crate::remote_pairing_batch::PeerOffers::watch_params(&request)?;
        }
        if own_watch {
            let request: serde_json::Value =
                serde_json::from_slice(&request).map_err(|_| FED_BAD_CALL)?;
            if !declared_operations::empty_params(&request["params"]) {
                return Err("fed_bad_request");
            }
        }
        if !has_open_budget {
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
            target_pin,
        })
    }

    /// Send an admitted subscription to the module and, once it accepts and
    /// the peer's authority still allows it, open it.
    async fn dispatch(
        self: Arc<Self>,
        id: u64,
        module: String,
        op: String,
        pending: PendingDispatch,
        mut timings: crate::subc::PeerDispatchTimings,
    ) {
        macro_rules! finish_open {
            () => {{
                timings.log(
                    "watch open",
                    &module,
                    &op,
                    crate::forwarder::CallSurfaceKind::Management,
                    Some(self.peer.public_key),
                );
                return;
            }};
        }
        let PendingDispatch {
            request,
            route_lock,
            snapshot,
            cancelled,
            target_pin,
        } = pending;
        let own_watch = self.own_declared_watch(&module, &op);
        let batch_watch = Self::is_batch_watch(&module, &op);
        let declaration_fence =
            if own_watch.is_some() || batch_watch || is_presence_watch(&module, &op) {
                None
            } else {
                snapshot.declaration_only_fence(
                    &self.peer,
                    &module,
                    crate::forwarder::CallSurfaceKind::Management,
                    &op,
                )
            };
        let subscribed = {
            let opening = timings
                .measure(
                    crate::subc::PeerDispatchStage::RelayRouteLock,
                    cancelled.run_until_cancelled(route_lock.read()),
                )
                .await;
            let Some(_opening) = opening else {
                finish_open!();
            };
            if !self.is_pending(id) {
                finish_open!();
            }
            let device_class = self.authority.device_class();
            if let Some(operations) = own_watch {
                Ok((operations.watch(), device_class))
            } else if batch_watch {
                match self.batch_offers.get() {
                    Some(offers) => offers
                        .watch(&request)
                        .await
                        .map(|watch| (watch, device_class))
                        .map_err(str::to_owned),
                    None => Err("fed_not_authorized".into()),
                }
            } else if let Some(code) = declaration_fence.and_then(|_| {
                self.authority
                    .still_exposed(&self.peer, &module, &op, &snapshot)
                    .err()
            }) {
                Err(code.to_string())
            } else {
                self.routes
                    .subscribe_timed(
                        &module,
                        &op,
                        request,
                        device_class,
                        declaration_fence,
                        target_pin,
                        &cancelled,
                        &mut timings,
                    )
                    .await
            }
        };
        let (mut watch, device_class) = match subscribed {
            Ok(subscribed) => subscribed,
            Err(error) => {
                // The module's own refusal is not relayed, only that the
                // target could not take the subscription.
                if self.take_pending(id) {
                    let code = if batch_watch && error == "fed_not_authorized" {
                        "fed_not_authorized"
                    } else if batch_watch && error == "fed_bad_request" {
                        "fed_bad_request"
                    } else if error == FED_NOT_EXPOSED {
                        FED_NOT_EXPOSED
                    } else {
                        FED_TARGET_UNAVAILABLE
                    };
                    timings
                        .measure(
                            crate::subc::PeerDispatchStage::RelayReply,
                            self.refuse(id, &module, &op, code),
                        )
                        .await;
                }
                finish_open!();
            }
        };
        if !self.is_pending(id) {
            // Cancelled while the module decided; already answered.
            watch.unsubscribe();
            finish_open!();
        }
        if let Err(code) = self
            .authority
            .still_exposed(&self.peer, &module, &op, &snapshot)
        {
            watch.unsubscribe();
            drop(watch);
            if self.take_pending(id) {
                timings
                    .measure(
                        crate::subc::PeerDispatchStage::RelayReply,
                        self.refuse(id, &module, &op, code),
                    )
                    .await;
            }
            finish_open!();
        }
        let Some(slot) = self.begin_opening(id) else {
            watch.unsubscribe();
            drop(watch);
            // Still pending means every subscription of the session was ended
            // while the module decided, so this one is refused, not opened.
            // Otherwise it was cancelled and already answered.
            if self.take_pending(id) {
                timings
                    .measure(
                        crate::subc::PeerDispatchStage::RelayReply,
                        self.refuse(id, &module, &op, FED_TARGET_UNAVAILABLE),
                    )
                    .await;
            }
            finish_open!();
        };
        timings
            .measure(
                crate::subc::PeerDispatchStage::RelayAudit,
                self.audit(id, &module, &op, DECISION_OPENED, None, None),
            )
            .await;
        // Counted before `open` is queued, so health never shows fewer live
        // subscriptions than the peer has been told about. The count is given
        // back when the subscription ends, or when it is dropped unended.
        let live_count = LiveCount::open(Arc::clone(&self.health), self.peer.public_key);
        tracing::info!(target: "subscription", peer_id = %self.peer_fp, module_name = %module,
            operation = %op, subscription_id = id,
            "fed subscription open");
        timings
            .measure(
                crate::subc::PeerDispatchStage::RelayReply,
                self.wire.send(FedHeader::Open { id }, Vec::new()),
            )
            .await;
        timings.log(
            "watch open",
            &module,
            &op,
            crate::forwarder::CallSurfaceKind::Management,
            Some(self.peer.public_key),
        );
        let lane = self.wire.notice_lane(id);
        let (served, stop) = ServedSubscription::new(
            id,
            module,
            op,
            device_class,
            declaration_fence.cloned(),
            slot,
            lane,
            live_count,
            watch.relay_queue_bytes(),
        );
        let ending = {
            let mut entries = self.entries();
            match entries.remove(&id) {
                Some(Entry::Opening { ending: None, .. }) => {
                    entries.insert(id, Entry::Open(Arc::clone(&served)));
                    None
                }
                Some(Entry::Opening {
                    ending: Some(reason),
                    ..
                }) => Some(reason),
                _ => Some(END_UNSUBSCRIBED),
            }
        };
        if let Some(reason) = ending {
            if self.lost_with(reason) {
                watch.session_lost();
            } else {
                watch.unsubscribe();
            }
            drop(watch);
            drop(stop);
            self.finish(id, &served, reason).await;
        } else {
            // No await since the entry became Open, so a concurrent release
            // that sends a stop request finds the watcher already started.
            spawn_watcher(
                Arc::downgrade(&self),
                Arc::downgrade(&served),
                id,
                watch,
                stop,
            );
            // Authority changes while the audit or Open send awaited could
            // only see Opening. Recheck after publishing Open and starting its
            // watcher, so a watch revoked during Opening ends without waiting
            // for a later authority change.
            self.reevaluate().await;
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
                Some(Entry::Pending { module, op, .. }) => Action::Cancel { module, op },
                Some(Entry::Opening {
                    ending,
                    presence_watch,
                }) => {
                    // `open` is already on its way; the opening task ends the
                    // subscription right after it, with the first reason that
                    // arrived.
                    entries.insert(
                        id,
                        Entry::Opening {
                            ending: ending.or(Some(END_UNSUBSCRIBED)),
                            presence_watch,
                        },
                    );
                    Action::Nothing
                }
                Some(open @ Entry::Open(_)) => {
                    entries.insert(id, open);
                    Action::End
                }
                // The module already ended it; `end` follows its last notices.
                Some(draining @ Entry::Draining(_)) => {
                    entries.insert(id, draining);
                    Action::Nothing
                }
                None => Action::Nothing,
            }
        };
        match action {
            Action::Cancel { module, op } => {
                self.queue_refusal(id, module, op, FED_CANCELLED).await
            }
            Action::End => {
                self.end(id, END_UNSUBSCRIBED).await;
            }
            Action::Nothing => {}
        }
    }

    /// End an open subscription with `reason`. Every end of an open
    /// subscription goes through here, and the first trigger wins: it takes
    /// the subscription out of the relay, so a later trigger for the same id
    /// finds nothing and returns false. The one exception is an end the
    /// module chose (`completed` or `module_error`) that is still waiting for
    /// its notices: it stays in the relay as [`Entry::Draining`] until they
    /// are written, and any later reason that discards a backlog takes it
    /// over, so a revocation, rotation or session close still applies.
    ///
    /// The module side is unsubscribed and the limits released first, then
    /// the `subscription_ended` row is written and `end` is queued. For
    /// `completed` and `module_error` the `end` waits until the notices the
    /// module sent before ending are written; should none of them be written
    /// for [`DRAIN_STALL_LIMIT`], they are discarded and the subscription ends
    /// `lagged` instead. Any other reason discards them before `end`. With
    /// `session_closed` no frame is written at all.
    pub(crate) async fn end(&self, id: u64, reason: &str) -> bool {
        let drains = reason == END_COMPLETED || reason == END_MODULE_ERROR;
        let served = {
            let mut entries = self.entries();
            match entries.get(&id) {
                Some(Entry::Open(served)) => {
                    let served = Arc::clone(served);
                    if drains {
                        entries.insert(id, Entry::Draining(Arc::clone(&served)));
                    } else {
                        entries.remove(&id);
                    }
                    served
                }
                Some(Entry::Draining(served)) if !drains => {
                    // The draining end's own task reports this reason.
                    let served = Arc::clone(served);
                    entries.remove(&id);
                    Self::override_drain(&served, reason);
                    return true;
                }
                _ => return false,
            }
        };
        self.finish(id, &served, reason).await
    }

    async fn finish(&self, id: u64, served: &ServedSubscription, reason: &str) -> bool {
        // `completed` and `module_error` are the module ending the
        // subscription itself, so every notice it sent is already queued; the
        // peer receives all of them before the `end`.
        let drains = reason == END_COMPLETED || reason == END_MODULE_ERROR;
        if !drains {
            served.discard();
        }
        if !served.release(self.lost_with(reason)).await {
            if drains {
                // Never leave a draining entry behind in the relay.
                self.settle_drain(id, served);
            }
            return false;
        }
        let reason: String = if drains {
            let drained = served.wait_drained(DRAIN_STALL_LIMIT).await;
            match self.settle_drain(id, served) {
                // A later trigger took the end over and discarded the backlog.
                Some(overridden) => overridden,
                None if !drained => {
                    // The session is up but never wrote the backlog. Ending
                    // without it is a `lagged` end: the phone resubscribes from
                    // its cursor and reads what it missed, and no notice
                    // follows the `end`.
                    tracing::info!(target: "subscription", peer_id = %self.peer_fp,
                        name = %self.peer.name, subscription_id = id,
                        stalled_ms = DRAIN_STALL_LIMIT.as_millis(), reason = END_LAGGED,
                        replaced_reason = reason,
                        "the notices of a subscription were not written in time; ending it as lagged");
                    served.discard();
                    END_LAGGED.to_string()
                }
                None => reason.to_string(),
            }
        } else {
            reason.to_string()
        };
        let reason = reason.as_str();
        self.record_end(served, reason);
        let body = if reason == END_MODULE_ERROR {
            served
                .module_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.append_audit(self.ended_event(served, reason, &body))
            .await;
        self.announce_end(served, reason, body).await;
        true
    }

    /// Close the wait of a draining end. `None` when it still owned the
    /// subscription, which it now takes out of the relay; otherwise the reason
    /// of the trigger that took the end over.
    fn settle_drain(&self, id: u64, served: &ServedSubscription) -> Option<String> {
        let mut entries = self.entries();
        if matches!(
            entries.get(&id),
            Some(Entry::Draining(draining)) if std::ptr::eq(Arc::as_ptr(draining), served)
        ) {
            entries.remove(&id);
            return None;
        }
        served
            .overridden
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    /// Take over the draining end of `served` with `reason`: discard its
    /// backlog so its own end task stops waiting and reports `reason`. Called
    /// with the subscription already taken out of the relay.
    fn override_drain(served: &ServedSubscription, reason: &str) {
        *served
            .overridden
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(reason.to_string());
        served.discard();
    }

    /// End many open subscriptions with one reason that discards their
    /// backlog, together: every module side is released at once, and their
    /// `subscription_ended` rows are written in one transaction before any
    /// `end` is queued. Each subscription keeps the order a single end has.
    async fn finish_all(&self, ended: Vec<Arc<ServedSubscription>>, reason: &str) {
        debug_assert!(
            reason != END_COMPLETED && reason != END_MODULE_ERROR,
            "only reasons that discard the backlog end subscriptions together"
        );
        for served in &ended {
            served.discard();
        }
        let lost = self.lost_with(reason);
        let released =
            futures_util::future::join_all(ended.iter().map(|served| served.release(lost))).await;
        let ended: Vec<Arc<ServedSubscription>> = ended
            .into_iter()
            .zip(released)
            .filter_map(|(served, first)| first.then_some(served))
            .collect();
        if ended.is_empty() {
            return;
        }
        let events: Vec<AuditEvent> = ended
            .iter()
            .map(|served| {
                self.record_end(served, reason);
                self.ended_event(served, reason, &[])
            })
            .collect();
        self.append_audits(events).await;
        for served in &ended {
            self.announce_end(served, reason, Vec::new()).await;
        }
    }

    /// Whether a subscription ending with `reason` ends because the
    /// connection was lost. One the device unsubscribed just before keeps the
    /// reason it ended with.
    fn lost_with(&self, reason: &str) -> bool {
        reason == END_SESSION_CLOSED && self.session_lost.load(Ordering::Acquire)
    }

    fn record_end(&self, served: &ServedSubscription, reason: &str) {
        if reason == END_SESSION_CLOSED {
            self.limits.record_reopen_credit(
                &self.peer_fp,
                &served.module,
                &served.op,
                self.peer.max_subscriptions,
            );
        }
        served.count_ended(reason);
    }

    /// The `subscription_ended` row for `served`. As for a call's module
    /// error, a `module_error` row records the error's code and a bounded
    /// prefix of its message, never the body, so an operator can see why a
    /// watch ended without the phone's help.
    fn ended_event(&self, served: &ServedSubscription, reason: &str, body: &[u8]) -> AuditEvent {
        let duration_ms = u64::try_from(served.opened_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut event = self.audit_event(
            served.id,
            &served.module,
            &served.op,
            DECISION_ENDED,
            Some(reason),
            Some(duration_ms),
        );
        event.detail = (reason == END_MODULE_ERROR)
            .then(|| crate::forwarder::module_error_audit_detail(body))
            .flatten();
        event
    }

    /// Log the end of `served` and queue its `end` frame, after its row was
    /// written. A session that is gone gets the log line but no frame.
    async fn announce_end(&self, served: &ServedSubscription, reason: &str, body: Vec<u8>) {
        let id = served.id;
        tracing::info!(target: "subscription", peer_id = %self.peer_fp,
            module_name = %served.module, operation = %served.op, subscription_id = id, reason,
            "fed subscription end");
        if reason == END_SESSION_CLOSED {
            return;
        }
        self.wire
            .send(
                FedHeader::End {
                    id,
                    reason: reason.to_string(),
                },
                body,
            )
            .await;
    }

    async fn module_ended(&self, id: u64, end: ModuleWatchEnd) {
        let reason = match end {
            ModuleWatchEnd::Completed => END_COMPLETED,
            ModuleWatchEnd::ModuleError(body) => {
                let open = match self.entries().get(&id) {
                    Some(Entry::Open(served)) => Some(Arc::clone(served)),
                    _ => None,
                };
                if let Some(served) = open {
                    *served
                        .module_error
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(module_error_end_body(body, self.peer_max_body_bytes));
                }
                END_MODULE_ERROR
            }
            ModuleWatchEnd::Backpressure => END_LAGGED,
            ModuleWatchEnd::Lost(cause) => {
                tracing::info!(target: "subscription", peer_id = %self.peer_fp,
                    name = %self.peer.name, subscription_id = id, detail = %cause,
                    "the module side of a subscription was lost");
                END_MODULE_RESTARTED
            }
        };
        self.end(id, reason).await;
    }

    /// End every subscription of the session with `reason`, and open no more:
    /// for a key rotation, the daemon's drain notice, or the session closing.
    /// A subscription still being opened ends right after its `open`; one the
    /// module has not accepted yet is refused.
    pub(crate) async fn end_all(&self, reason: &'static str) {
        self.end_session_subscriptions(reason, false).await;
    }

    /// End the session's subscriptions for the daemon's drain notice. An
    /// admitted change can be waiting for this device's own confirmation, and
    /// the drain waits for that change. Until every such confirmation is
    /// settled, which the returned future reports, the device's presence
    /// watch stays open. `None` when nothing is awaited and all have ended.
    async fn end_for_drain(&self) -> Option<BoxFuture<'static, ()>> {
        let settled = self.routes.device_requests_settled();
        self.end_session_subscriptions(END_DRAINING, settled.is_some())
            .await;
        settled
    }

    async fn end_session_subscriptions(&self, reason: &'static str, keep_presence: bool) {
        let mut open: Vec<Arc<ServedSubscription>> = {
            let mut entries = self.entries();
            self.closing.store(true, Ordering::Release);
            let mut open = Vec::new();
            entries.retain(|_, entry| match entry {
                Entry::Open(served)
                    if keep_presence && is_presence_watch(&served.module, &served.op) =>
                {
                    true
                }
                // Taken out now, so this end is the first trigger for each.
                Entry::Open(served) => {
                    open.push(Arc::clone(served));
                    false
                }
                // A module-chosen end still writing its last notices: this
                // reason takes it over, and its own end task reports it.
                Entry::Draining(served) => {
                    Self::override_drain(served, reason);
                    false
                }
                Entry::Opening {
                    ending,
                    presence_watch,
                } => {
                    if !(keep_presence && *presence_watch) {
                        ending.get_or_insert(reason);
                    }
                    true
                }
                Entry::Pending { .. } => reason != END_SESSION_CLOSED,
            });
            open
        };
        open.sort_unstable_by_key(|served| served.id);
        self.finish_all(open, reason).await;
    }

    /// The session is gone: release every subscription's module side and
    /// record each as ended `session_closed`, without frames. Refusals still
    /// queued are written first, so none loses its audit row with the relay.
    /// `lost` says that the connection failed, rather than either side ending
    /// the session.
    pub(crate) async fn close_session(&self, lost: bool) {
        self.session_lost.store(lost, Ordering::Release);
        self.flush_refusals().await;
        self.end_all(END_SESSION_CLOSED).await;
    }

    /// Recheck every open subscription against the peer's current authority
    /// and the local catalog, after either changed, and end the ones that may
    /// no longer run: `revoked` when the peer itself lost standing (it is no
    /// longer verified, its membership no longer admits new work, or its
    /// device class changed), `not_exposed` when only the operation lost
    /// exposure or stopped being a watch, and `module_restarted` instead when
    /// that loss is because the module's sharing is unavailable (it has not
    /// registered or published its sharing declaration again yet). A session
    /// that is gone is left to [`SubscriptionRelay::close_session`].
    pub(crate) async fn reevaluate(&self) {
        let open: Vec<Arc<ServedSubscription>> = self
            .entries()
            .values()
            .filter_map(|entry| match entry {
                // A draining end is rechecked too: a revocation during its
                // wait discards the backlog and ends it with the new reason.
                Entry::Open(served) | Entry::Draining(served) => Some(Arc::clone(served)),
                _ => None,
            })
            .collect();
        // Nothing to recheck; skip reading the authority at all.
        if open.is_empty() {
            return;
        }
        if self.authority.session_gone() {
            return;
        }
        let snapshot = self.authority.snapshot();
        let membership_refused = self.authority.membership_refused();
        let device_class = self.authority.device_class();
        let presence_admitted = open
            .iter()
            .any(|served| is_presence_watch(&served.module, &served.op))
            && self.routes.permits_presence_watch();
        // The catalog is borrowed only while deciding, with no other lock held
        // and no await. A subscription that ended meanwhile is skipped by
        // `end`, and one that opened after the list was taken rechecks for
        // itself once it is open.
        let mut ends: Vec<(u64, &'static str)> = {
            let catalog = self.catalog.borrow();
            open.iter()
                .filter_map(|served| {
                    let id = served.id;
                    if !snapshot.effective_verified
                        || membership_refused
                        || device_class != served.device_class
                    {
                        return Some((id, END_REVOKED));
                    }
                    if self
                        .own_declared_watch(&served.module, &served.op)
                        .is_some()
                    {
                        if !declared_operations::class_admits_own_call(
                            snapshot.device_class,
                            &served.op,
                        ) {
                            return Some((id, END_REVOKED));
                        }
                        if snapshot.module_unavailable(&served.module) {
                            return Some((id, END_MODULE_RESTARTED));
                        }
                        return snapshot
                            .exposure_indeterminate
                            .then_some((id, END_NOT_EXPOSED));
                    }
                    if Self::is_batch_watch(&served.module, &served.op) {
                        return (!crate::remote_pairing_batch::class_admits(snapshot.device_class))
                            .then_some((id, END_REVOKED));
                    }
                    if is_presence_watch(&served.module, &served.op) {
                        if !presence_admitted {
                            return Some((id, END_REVOKED));
                        }
                        if snapshot.module_unavailable(&served.module) {
                            return Some((id, END_MODULE_RESTARTED));
                        }
                        return snapshot
                            .exposure_indeterminate
                            .then_some((id, END_NOT_EXPOSED));
                    }
                    let still_watch = match catalog.as_ref() {
                        // A module missing from the catalog has gone away, and
                        // its own end reports that; only a listed operation
                        // that is no longer a watch ends the subscription here.
                        Some(Ok(catalog)) => catalog
                            .modules
                            .iter()
                            .find(|local| local.module_id == served.module)
                            .is_none_or(|local| local.is_watch_operation(&served.op)),
                        _ => true,
                    };
                    let profile_grants = snapshot.profile_grants(
                        &self.peer,
                        CallSurfaceKind::Management,
                        &served.module,
                        &served.op,
                    );
                    // A watch that loses profile authority cannot silently
                    // switch to an unverified declaration route. A declared
                    // watch can stay open only under the fence it opened with.
                    let declaration_grants =
                        served.declaration_fence.as_ref().is_some_and(|fence| {
                            snapshot.declaration_fence(
                                &served.module,
                                crate::forwarder::CallSurfaceKind::Management,
                                &served.op,
                            ) == Some(fence)
                        });
                    let exposed = !snapshot.exposure_indeterminate
                        && !NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&served.op.as_str())
                        && (profile_grants || declaration_grants);
                    // A module that is merely not back yet is not a withdrawal:
                    // the origin may reopen the watch once it returns.
                    let reason = if snapshot.module_unavailable(&served.module)
                        || (served.declaration_fence.is_some()
                            && snapshot.declaration_unread(&served.module))
                        || (!exposed
                            && snapshot.restart_offer_refusal(
                                &self.peer,
                                CallSurfaceKind::Management,
                                &served.module,
                                &served.op,
                            )) {
                        END_MODULE_RESTARTED
                    } else {
                        END_NOT_EXPOSED
                    };
                    (!exposed || !still_watch).then_some((id, reason))
                })
                .collect()
        };
        ends.sort_unstable();
        for (id, reason) in ends {
            self.end(id, reason).await;
        }
    }

    /// Queue one notice the module sent. False when it does not fit: the
    /// relay queue is full, or the notice alone is larger than the queue or
    /// the peer's body cap. The subscription then ends `lagged`; a notice is
    /// never dropped on its own while the subscription lives.
    fn push_notice(&self, served: &Arc<ServedSubscription>, body: Vec<u8>) -> bool {
        let len = body.len();
        let mut queue = served.queue();
        if queue.discarded || self.lane_state().closed {
            // Ending, or nothing can be written any more: the notice goes
            // with the rest of the backlog.
            return true;
        }
        // The byte budget also refuses a single notice larger than the whole
        // queue, even when the queue is empty.
        let notice_limit = if is_presence_watch(&served.module, &served.op) {
            // A replay can deliver all held and device-route requests before
            // the session's writer gets a turn, and a mark after them.
            crate::presence::MAX_QUEUED_NOTICES
        } else {
            RELAY_QUEUE_NOTICES
        };
        if len as u64 > self.peer_max_body_bytes
            || queue.notices.len() >= notice_limit
            || queue.bytes + len > served.relay_queue_bytes
        {
            return false;
        }
        queue.notices.push_back(body);
        queue.bytes += len;
        if !queue.ready {
            queue.ready = true;
            self.lane_state().ready.push_back(Arc::clone(served));
        }
        drop(queue);
        self.lane_wake.notify_one();
        true
    }

    fn lane_state(&self) -> MutexGuard<'_, LaneState> {
        self.lane
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Move queued notices into the session's lane, one per subscription in
    /// turn, until the lane is full or nothing is queued. True when the lane
    /// was full. Each laned notice's receipt is added to `written`.
    fn fill_lane(self: &Arc<Self>, written: &mut LanedNotices) -> bool {
        // The driver can write a whole batch between pump turns. Retire every
        // completed receipt before refilling, not just the one that woke us.
        while let Some(Some(served)) = written.next().now_or_never() {
            served.left_lane();
        }
        loop {
            // A driver slot frees at dequeue, before its write receipt is
            // ready. Count that in-progress write against the same budget.
            if written.len() >= NOTICE_LANE_DEPTH {
                return true;
            }
            let Some(served) = self.lane_state().ready.pop_front() else {
                return false;
            };
            let mut queue = served.queue();
            queue.ready = false;
            if queue.discarded {
                continue;
            }
            let Some(body) = queue.notices.pop_front() else {
                continue;
            };
            let len = body.len();
            match served.lane.try_send(body) {
                Ok(receipt) => {
                    queue.bytes -= len;
                    queue.in_lane += 1;
                    let more = !queue.notices.is_empty();
                    queue.ready = more;
                    drop(queue);
                    if more {
                        // To the back of the ring: every other subscription
                        // with a notice ready gets a slot before this one's
                        // next notice.
                        self.lane_state().ready.push_back(Arc::clone(&served));
                    }
                    written.push(Box::pin(async move {
                        let _ = receipt.await;
                        served
                    }));
                }
                Err(NoticeSendError::Full(body)) => {
                    queue.notices.push_front(body);
                    queue.ready = true;
                    drop(queue);
                    self.lane_state().ready.push_front(served);
                    return true;
                }
                Err(NoticeSendError::Ended(_)) => {
                    queue.notices.clear();
                    queue.bytes = 0;
                    drop(queue);
                    served.drained.notify_waiters();
                }
                Err(NoticeSendError::Send {
                    error: SessionSendError::Closed,
                    ..
                }) => {
                    queue.notices.clear();
                    queue.bytes = 0;
                    drop(queue);
                    self.lane_state().closed = true;
                    served.drained.notify_waiters();
                }
                Err(NoticeSendError::Send { .. }) => {
                    // The frame cannot be encoded. `push_notice` refuses any
                    // notice above the peer's body cap, so this is not
                    // expected; end the subscription rather than skip one.
                    queue.notices.clear();
                    queue.bytes = 0;
                    drop(queue);
                    let relay = Arc::clone(self);
                    let id = served.id;
                    tokio::spawn(async move {
                        relay.end(id, END_LAGGED).await;
                    });
                }
            }
        }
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

    fn begin_opening(&self, id: u64) -> Option<SubscriptionSlot> {
        let mut entries = self.entries();
        if self.closing.load(Ordering::Acquire) {
            return None;
        }
        let entry = entries.get_mut(&id)?;
        let Entry::Pending { module, op, .. } = &*entry else {
            return None;
        };
        let opening = Entry::Opening {
            ending: None,
            presence_watch: is_presence_watch(module, op),
        };
        let Entry::Pending { slot, .. } = std::mem::replace(entry, opening) else {
            unreachable!("pending entry was checked while locked");
        };
        Some(slot)
    }

    /// Write the refusal row, then send the refusal.
    async fn refuse(&self, id: u64, module: &str, op: &str, code: &str) {
        tracing::info!(target: "subscription", peer_id = %self.peer_fp,
            name = %fed_core::pairing::display_safe(&self.peer.name), module_name = module,
            operation = op, code,
            "fed subscription refused");
        let mut event = self.audit_event(id, module, op, DECISION_REFUSED, Some(code), None);
        event.detail = Some(AuditEvent::refusal_detail(code, None));
        self.append_audit(event).await;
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
        self.append_audit(self.audit_event(id, module, op, decision, outcome, duration_ms))
            .await;
    }

    /// The row `audit` writes, before it is appended, so a caller can add a
    /// `detail`.
    fn audit_event(
        &self,
        id: u64,
        module: &str,
        op: &str,
        decision: &str,
        outcome: Option<&str>,
        duration_ms: Option<u64>,
    ) -> AuditEvent {
        AuditEvent {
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
        }
    }

    async fn append_audit(&self, event: AuditEvent) {
        self.append_audits(vec![event]).await;
    }

    /// Append rows in order. More than one goes in a single transaction.
    async fn append_audits(&self, events: Vec<AuditEvent>) {
        let store = Arc::clone(&self.store);
        let appended = crate::blocking::run_blocking("subscription audit append", move || {
            match events.as_slice() {
                [event] => store.append_audit(event),
                events => store.append_audit_batch(events),
            }
        })
        .await;
        match appended {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(target: "subscription", %error, "subscription audit append failed")
            }
            Err(error) => {
                tracing::error!(target: "subscription", %error, "subscription audit task failed")
            }
        }
    }
}

/// Receipts of laned notices, each resolving to its subscription once the
/// notice was written or dropped.
type LanedNotices = FuturesUnordered<BoxFuture<'static, Arc<ServedSubscription>>>;

/// Most refusals waiting for their audit rows before the session's frame
/// loop waits for room.
const REFUSAL_QUEUE: usize = 64;

enum RefusalJob {
    Refuse {
        id: u64,
        module: String,
        op: String,
        code: &'static str,
    },
    /// Resolved once every refusal queued before it was written.
    Flush(oneshot::Sender<()>),
}

/// Write queued refusals in order: each audit row, then its frame. The task
/// holds the relay weakly, so it never keeps a closed session alive; it ends
/// when the relay, and with it the queue's sender, is dropped.
async fn run_refusals(relay: Weak<SubscriptionRelay>, mut jobs: mpsc::Receiver<RefusalJob>) {
    while let Some(job) = jobs.recv().await {
        match job {
            RefusalJob::Refuse {
                id,
                module,
                op,
                code,
            } => {
                let Some(relay) = relay.upgrade() else {
                    return;
                };
                relay.refuse(id, &module, &op, code).await;
            }
            RefusalJob::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

/// The body of `end {module_error}`: the module's error body rewrapped as for
/// a call's error terminal, so a module cannot forge a `fed_` code. A body
/// larger than the peer accepts is replaced by the serving-authored
/// `fed_body_too_large` body a call terminal gets, which keeps the frame a
/// valid `module_error` end.
pub(crate) fn module_error_end_body(body: Vec<u8>, peer_max_body_bytes: u64) -> Vec<u8> {
    let body = relayed_module_error_body(body);
    let body_len = body.len() as u64;
    if body_len > peer_max_body_bytes {
        return body_too_large_error_body(body_len, peer_max_body_bytes);
    }
    body
}

/// Fill the session's notice lane from the relay queues whenever a notice is
/// queued or a lane slot frees up. Runs until the relay is dropped.
async fn run_notice_pump(
    relay: Weak<SubscriptionRelay>,
    wake: Arc<Notify>,
    shutdown: CancellationToken,
) {
    let mut written = LanedNotices::new();
    loop {
        // `notify_one` keeps a permit when nobody waits, so a notice queued
        // while the lane is being filled still wakes the next wait.
        let queued = wake.notified();
        let capacity = match relay.upgrade() {
            Some(relay) => {
                let full = relay.fill_lane(&mut written);
                (full && written.is_empty()).then(|| Arc::clone(&relay.wire))
            }
            None => return,
        };
        tokio::select! {
            () = shutdown.cancelled() => return,
            Some(served) = written.next(), if !written.is_empty() => served.left_lane(),
            () = queued => {}
            open = async { capacity.as_ref().expect("full shared lane").wait_notice_capacity().await },
                if capacity.is_some() => if !open { return; },
        }
    }
}

/// End subscriptions when something outside them says they must: the peer's
/// authority changing, the local catalog changing, or the daemon's drain
/// notice. Runs until the relay is dropped.
async fn watch_authority(
    relay: Weak<SubscriptionRelay>,
    authority: Arc<dyn SubscriptionAuthority>,
    mut catalog: watch::Receiver<CatalogWatchValue>,
    drain: Arc<ServingDrain>,
    shutdown: CancellationToken,
) {
    let mut catalog_open = true;
    // Set once the drain notice has been applied, while a presence watch
    // stays open for a confirmation the drain is waiting for.
    let mut settled: Option<BoxFuture<'static, ()>> = None;
    loop {
        // Registered before the recheck, so a change during it is not missed.
        let changed = authority.changed();
        {
            let Some(relay) = relay.upgrade() else {
                return;
            };
            if settled.is_none() && drain.is_draining() {
                settled = relay.end_for_drain().await;
                if settled.is_none() {
                    return;
                }
            }
            relay.reevaluate().await;
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = changed => {}
            result = catalog.changed(), if catalog_open => {
                if result.is_err() {
                    catalog_open = false;
                }
            }
            () = drain.draining(), if settled.is_none() => {}
            () = async { settled.as_mut().expect("checked by the guard").await },
                if settled.is_some() =>
            {
                if let Some(relay) = relay.upgrade() {
                    relay.end_all(END_DRAINING).await;
                }
                return;
            }
        }
    }
}

/// Scripted modules and authority for subscription tests, shared with the
/// session tests in `runtime.rs`.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::{mpsc, Semaphore};

    /// What the test can see and do to one accepted module subscription.
    pub(crate) struct WatchProbe {
        unsubscribed: Arc<AtomicBool>,
        session_lost: Arc<AtomicBool>,
        notices: StdMutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
        sent: AtomicUsize,
        taken: Arc<AtomicUsize>,
        end: StdMutex<Option<oneshot::Sender<ModuleWatchEnd>>>,
    }

    impl WatchProbe {
        pub(crate) fn unsubscribed(&self) -> bool {
            self.unsubscribed.load(Ordering::SeqCst)
        }

        /// Whether it was released because the connection was lost.
        pub(crate) fn session_lost(&self) -> bool {
            self.session_lost.load(Ordering::SeqCst)
        }

        /// Send one notice from the module side.
        pub(crate) fn notify(&self, body: Vec<u8>) {
            let notices = self.notices.lock().unwrap();
            let sender = notices.as_ref().expect("module side already ended");
            // A relay that already let go of the module side drops it.
            if sender.send(body).is_ok() {
                self.sent.fetch_add(1, Ordering::SeqCst);
            }
        }

        /// Whether the relay has taken every notice sent so far.
        pub(crate) fn all_taken(&self) -> bool {
            self.taken.load(Ordering::SeqCst) >= self.sent.load(Ordering::SeqCst)
        }

        /// End the subscription from the module side, after the notices
        /// already sent.
        pub(crate) fn end(&self, end: ModuleWatchEnd) {
            self.notices.lock().unwrap().take();
            let sender = self.end.lock().unwrap().take();
            let _ = sender.expect("module side already ended").send(end);
        }
    }

    struct ScriptedWatch {
        unsubscribed: Arc<AtomicBool>,
        session_lost: Arc<AtomicBool>,
        notices: mpsc::UnboundedReceiver<Vec<u8>>,
        taken: Arc<AtomicUsize>,
        end: Option<oneshot::Receiver<ModuleWatchEnd>>,
    }

    #[async_trait::async_trait]
    impl ModuleWatch for ScriptedWatch {
        fn unsubscribe(&mut self) {
            self.unsubscribed.store(true, Ordering::SeqCst);
        }

        fn session_lost(&mut self) {
            self.session_lost.store(true, Ordering::SeqCst);
            self.unsubscribe();
        }

        async fn next(&mut self) -> Option<Vec<u8>> {
            let notice = self.notices.recv().await;
            if notice.is_some() {
                self.taken.fetch_add(1, Ordering::SeqCst);
            }
            notice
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
        target_pins: AtomicBool,
        declaration_fence: StdMutex<Option<crate::runtime::DeclarationFence>>,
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
                target_pins: AtomicBool::new(false),
                declaration_fence: Default::default(),
                hold: StdMutex::new(None),
                watches: StdMutex::new(Vec::new()),
                closed: StdMutex::new(Vec::new()),
                closes: watch::channel(0).0,
            })
        }

        pub(crate) fn require_target_pins(&self) {
            self.target_pins.store(true, Ordering::SeqCst);
        }

        pub(crate) fn expect_declaration_fence(&self, fence: crate::runtime::DeclarationFence) {
            *self.declaration_fence.lock().unwrap() = Some(fence);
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
        fn supports_target_pins(&self) -> bool {
            self.target_pins.load(Ordering::SeqCst)
        }

        fn permits_module(&self, _module: &str) -> bool {
            true
        }

        async fn subscribe_timed(
            &self,
            module: &str,
            op: &str,
            request: Vec<u8>,
            device_class: Option<&'static str>,
            fence: Option<&crate::runtime::DeclarationFence>,
            _target_pin: Option<subc_control::RouteTargetPin>,
            cancelled: &CancellationToken,
            _timings: &mut crate::subc::PeerDispatchTimings,
        ) -> Result<(Box<dyn ModuleWatch>, Option<&'static str>), String> {
            if fence.is_some() && self.declaration_fence.lock().unwrap().as_ref() != fence {
                return Err(FED_TARGET_UNAVAILABLE.to_string());
            }
            if cancelled.is_cancelled() {
                return Err(FED_CANCELLED.to_string());
            }
            self.subscribe(module, op, request, device_class).await
        }
        async fn subscribe(
            &self,
            module: &str,
            _op: &str,
            request: Vec<u8>,
            device_class: Option<&'static str>,
        ) -> Result<(Box<dyn ModuleWatch>, Option<&'static str>), String> {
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
            let (notices, notices_rx) = mpsc::unbounded_channel();
            let taken = Arc::new(AtomicUsize::new(0));
            let probe = Arc::new(WatchProbe {
                unsubscribed: Arc::new(AtomicBool::new(false)),
                session_lost: Arc::new(AtomicBool::new(false)),
                notices: StdMutex::new(Some(notices)),
                sent: AtomicUsize::new(0),
                taken: Arc::clone(&taken),
                end: StdMutex::new(Some(end)),
            });
            self.watches.lock().unwrap().push(Arc::clone(&probe));
            Ok((
                Box::new(ScriptedWatch {
                    unsubscribed: Arc::clone(&probe.unsubscribed),
                    session_lost: Arc::clone(&probe.session_lost),
                    notices: notices_rx,
                    taken,
                    end: Some(ended),
                }),
                device_class,
            ))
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
        pub(super) current: StdMutex<DispatchAuthoritySnapshot>,
        gate_open: AtomicBool,
        membership_refused: AtomicBool,
        pub(super) device_class: StdMutex<Option<&'static str>>,
        session_gone: AtomicBool,
        changed: Notify,
    }

    impl ScriptedAuthority {
        pub(crate) fn verified(static_expose: Vec<fed_core::profile::ExposeEntry>) -> Arc<Self> {
            Arc::new(Self {
                current: StdMutex::new(DispatchAuthoritySnapshot {
                    device_class: Some(crate::roster::DeviceClass::Phone),
                    effective_verified: true,
                    org_grant_exposure: None,
                    static_expose: static_expose.into(),
                    exposure_indeterminate: false,
                    session_generation: 1,
                    authority_generation: 1,
                    capability_generation: 0,
                    local_membership_generation: 0,
                    exposure_provenance: crate::store::ExposureProvenance::Local,
                    exposure_generation: 0,
                    unavailable_modules: Default::default(),
                    restart_offers: None,
                    declared_grants: None,
                    device_access_pending: false,
                    device_enabled: None,
                    grant_lease: None,
                }),
                gate_open: AtomicBool::new(true),
                membership_refused: AtomicBool::new(false),
                device_class: StdMutex::new(Some("phone")),
                session_gone: AtomicBool::new(false),
                changed: Notify::new(),
            })
        }

        /// Change the authority, as a profile reload or reconcile would.
        pub(crate) fn change(&self, change: impl FnOnce(&mut DispatchAuthoritySnapshot)) {
            {
                let mut current = self.current.lock().unwrap();
                change(&mut current);
                current.authority_generation += 1;
            }
            self.changed.notify_waiters();
        }

        pub(crate) fn close_gate(&self) {
            self.gate_open.store(false, Ordering::SeqCst);
        }

        /// A soft membership downgrade: the gate closes but the session stays.
        pub(crate) fn refuse_membership(&self) {
            self.gate_open.store(false, Ordering::SeqCst);
            self.membership_refused.store(true, Ordering::SeqCst);
            self.changed.notify_waiters();
        }

        pub(crate) fn set_device_class(&self, class: Option<&'static str>) {
            *self.device_class.lock().unwrap() = class;
            self.changed.notify_waiters();
        }

        /// The session is being torn down without a terminal, as a tombstone
        /// or hard fence does, and the authority change announces it.
        pub(crate) fn tear_down_session(&self) {
            self.session_gone.store(true, Ordering::SeqCst);
            self.change(|authority| authority.effective_verified = false);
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
        ) -> Result<(), &'static str> {
            let current = self.current.lock().unwrap();
            if current.effective_verified && current.module_unavailable(module) {
                return Err(FED_TARGET_UNAVAILABLE);
            }
            let exposed = current.authority_generation == snapshot.authority_generation
                && current.capability_generation == snapshot.capability_generation
                && !current.exposure_indeterminate
                && peer.exposes_operation(
                    module,
                    op,
                    current.effective_verified,
                    &current.static_expose,
                    current.org_grant_exposure.as_deref(),
                );
            if exposed {
                Ok(())
            } else {
                Err(FED_NOT_EXPOSED)
            }
        }

        fn membership_refused(&self) -> bool {
            self.membership_refused.load(Ordering::SeqCst)
        }

        fn device_class(&self) -> Option<&'static str> {
            *self.device_class.lock().unwrap()
        }

        fn session_gone(&self) -> bool {
            self.session_gone.load(Ordering::SeqCst)
        }

        fn changed(&self) -> BoxFuture<'_, ()> {
            let mut changed = Box::pin(self.changed.notified());
            changed.as_mut().enable();
            changed
        }
    }
}

#[cfg(test)]
pub(crate) use tests::assert_presence_replay_queues;

#[cfg(test)]
mod tests {
    mod authority_fences {
        include!("subscription_authority_tests.rs");
    }
    mod upkeep {
        include!("subscription_upkeep_tests.rs");
    }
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
    /// The body cap the recorded peer advertises.
    const PEER_MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;

    pub(crate) fn assert_presence_replay_queues(budget: usize, notices: Vec<Vec<u8>>) {
        let fixture = Fixture::new(1);
        let module = crate::consent_key::MODULE;
        let slot = fixture
            .limits
            .reserve(&fixture.fp(), module, 1, 1, &fixture.relay.routes)
            .unwrap();
        let (served, _stop) = ServedSubscription::new(
            1,
            module.into(),
            crate::presence::WATCH.into(),
            Some("phone"),
            None,
            slot,
            fixture.relay.wire.notice_lane(1),
            LiveCount::open(Arc::clone(&fixture.health), fixture.peer.public_key),
            budget,
        );
        // Do not yield to the writer: the open watch can replay all its
        // notices in one burst when the writer has no room to take them.
        assert!(notices.iter().map(Vec::len).sum::<usize>() > RELAY_QUEUE_BYTES);
        let count = notices.len();
        for notice in notices {
            assert!(
                fixture.relay.push_notice(&served, notice),
                "replay would end as lagged"
            );
        }
        assert_eq!(served.queue().notices.len(), count);
    }

    /// One frame the relay sent, with the audit rows for its id that existed
    /// at that moment and the peer's live count then. Notices record no rows.
    #[derive(Debug)]
    struct Sent {
        header: FedHeader,
        body: Vec<u8>,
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
            | FedHeader::Notice { id }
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
            if !matches!(
                &header,
                FedHeader::End { reason, .. } if reason == END_MODULE_ERROR
            ) {
                assert!(body.is_empty(), "these frames carry no body");
            }
            let audit = audit_rows(&self.dir, header_id(&header));
            let live = self.limits.live(&self.peer_fp);
            let _ = self.sent.send(Sent {
                header,
                body,
                audit,
                live,
            });
        }

        fn notice_lane(&self, id: u64) -> Arc<dyn NoticeLane> {
            Arc::new(RecordingLane {
                id,
                sent: self.sent.clone(),
                ended: AtomicBool::new(false),
            })
        }
    }

    /// A notice lane that is never full: each notice is recorded as written
    /// at once. Tests of a slow phone use a real session instead.
    struct RecordingLane {
        id: u64,
        sent: mpsc::UnboundedSender<Sent>,
        ended: AtomicBool,
    }

    impl NoticeLane for RecordingLane {
        fn try_send(&self, body: Vec<u8>) -> Result<oneshot::Receiver<()>, NoticeSendError> {
            if self.ended.load(Ordering::SeqCst) {
                return Err(NoticeSendError::Ended(body));
            }
            let _ = self.sent.send(Sent {
                header: FedHeader::Notice { id: self.id },
                body,
                audit: Vec::new(),
                live: 0,
            });
            let (written, receipt) = oneshot::channel();
            let _ = written.send(());
            Ok(receipt)
        }

        fn discard(&self) {
            self.ended.store(true, Ordering::SeqCst);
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
        Arc::new(
            Profile::parse_with_computer_peers(&json, own, |_| true)
                .unwrap()
                .peers
                .remove(0),
        )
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
                        payload_max_bytes: None,
                        name: name.to_string(),
                        kind: WireOpKind::Query,
                    })
                    .collect(),
                config_schema: serde_json::json!({"type": "object"}),
            }),
            management_concurrency: concurrency,
            operation_payload: Default::default(),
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
            outbound_projection_revision: None,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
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
        health: Arc<HealthState>,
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
            let wire: Arc<dyn SubscriptionWire> = Arc::new(RecordingWire {
                sent: sent_tx,
                dir: dir.clone(),
                limits: Arc::clone(&limits),
                peer_fp: peer.public_key.fingerprint(),
            });
            Self::with_wire(
                peer,
                limits,
                authority,
                local,
                (store, dir),
                (wire, sent),
                PEER_MAX_BODY_BYTES,
            )
        }

        fn with_wire(
            peer: Arc<Peer>,
            limits: Arc<SubscriptionLimits>,
            authority: Arc<ScriptedAuthority>,
            local: CatalogWatchValue,
            (store, dir): (Arc<FedStore>, PathBuf),
            (wire, sent): (Arc<dyn SubscriptionWire>, mpsc::UnboundedReceiver<Sent>),
            peer_max_body_bytes: u64,
        ) -> Self {
            let routes = ScriptedRoutes::new();
            let drain = ServingDrain::new();
            let (catalog, catalog_rx) = watch::channel(local);
            let health = Arc::new(HealthState::default());
            health.set_for_peer(peer.public_key, &peer.name, "established");
            let relay = SubscriptionRelay::new(
                RelayParts {
                    peer: Arc::clone(&peer),
                    incarnation: INCARNATION.to_string(),
                    peer_max_body_bytes,
                    wire,
                    store: Arc::clone(&store),
                    authority: authority.clone(),
                    drain: Arc::clone(&drain),
                    catalog: catalog_rx,
                    limits: Arc::clone(&limits),
                    health: Arc::clone(&health),
                    routes: routes.clone(),
                },
                None,
            );
            Self {
                relay,
                sent,
                routes,
                authority,
                drain,
                catalog,
                limits,
                health,
                peer,
                store,
                dir,
            }
        }

        fn fp(&self) -> String {
            self.peer.public_key.fingerprint()
        }

        fn reconnect(&self) -> Self {
            Self::session(
                Arc::clone(&self.peer),
                Arc::clone(&self.limits),
                Arc::clone(&self.authority),
                self.catalog.borrow().clone(),
            )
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
    fn route_cap_respects_the_sdk_watch_lane_and_window_headroom() {
        assert_eq!(route_credit_window(WireConcurrency::Serial), 1);
        assert_eq!(route_credit_window(WireConcurrency::ModuleManaged), 32);
        assert_eq!(
            route_credit_window(WireConcurrency::StatelessParallel),
            1024
        );
        for max in [1, 16, 24, 25, 28, 30, 64] {
            assert_eq!(
                watch_route_cap(max, WireConcurrency::ModuleManaged),
                max.min(24)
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

    // A refused subscribe must not hold the session's frame loop while its
    // audit row waits for the store: `on_subscribe` returns at once, and the
    // refusal frame still goes out only after its row is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_subscribe_does_not_hold_the_frame_loop_on_its_audit_row() {
        let mut fixture = Fixture::new(16);
        // SQLite's write lock, taken from a second connection, makes the
        // refusal row wait. The store's busy timeout is 5 s, longer than the
        // bound below, so an inline append would still be waiting.
        let writer = rusqlite::Connection::open(fixture.dir.join("store.db")).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let returned = tokio::time::timeout(
            Duration::from_secs(2),
            fixture.subscribe_to(1, "other", WATCH, BODY),
        )
        .await;
        let early_frame = fixture.sent.try_recv().ok();
        writer.execute_batch("ROLLBACK").unwrap();
        assert!(
            returned.is_ok(),
            "the refusal held the frame loop while its row waited for the store"
        );
        assert!(
            early_frame.is_none(),
            "the refusal frame went out before its row: {early_frame:?}"
        );
        fixture
            .expect_refused_undispatched(1, FED_UNKNOWN_MODULE)
            .await;
        fixture.cleanup();
    }
    #[tokio::test]
    async fn consumed_subscribe_is_refused_not_exposed_before_dispatch() {
        let mut fixture = Fixture::new(8);
        fixture
            .subscribe_to(1, "claustrum", "auth.watch_scoped", b"{}")
            .await;
        fixture
            .expect_refused_undispatched(1, FED_NOT_EXPOSED)
            .await;
        fixture.cleanup();
    }

    #[tokio::test]
    async fn consumed_subscribe_requires_current_computer_class_even_with_static_exposure() {
        for class in [
            Some("computer"),
            Some("phone"),
            Some("sim"),
            Some("app"),
            None,
        ] {
            let expose = vec![operation("claustrum", "auth.watch_scoped")];
            let peer = peer(&expose, 8);
            let authority = ScriptedAuthority::verified(expose);
            authority.set_device_class(class);
            let local = catalog(vec![module(
                "claustrum",
                &[("auth.watch_scoped", Some("watch"))],
                WireConcurrency::ModuleManaged,
            )]);
            let mut fixture = Fixture::session(peer, SubscriptionLimits::new(), authority, local);
            fixture
                .subscribe_to(1, "claustrum", "auth.watch_scoped", b"{}")
                .await;
            if class == Some("computer") {
                fixture.expect_open(1).await;
                assert_eq!(fixture.routes.requests().len(), 1);
                fixture.relay.close_session(false).await;
            } else {
                fixture
                    .expect_refused_undispatched(1, FED_NOT_EXPOSED)
                    .await;
            }
            fixture.cleanup();
        }
    }

    #[tokio::test]
    async fn no_class_can_watch_a_vault_approver_operation() {
        for class in ["phone", "app", "computer", "sim"] {
            let expose = vec![operation("claustrum", "secret.deposit")];
            let peer = peer(&expose, 8);
            let authority = ScriptedAuthority::verified(expose);
            authority.set_device_class(Some(class));
            let local = catalog(vec![module(
                "claustrum",
                &[("secret.deposit", Some("watch"))],
                WireConcurrency::ModuleManaged,
            )]);
            let mut fixture = Fixture::session(peer, SubscriptionLimits::new(), authority, local);
            fixture
                .subscribe_to(1, "claustrum", "secret.deposit", b"{}")
                .await;
            fixture
                .expect_refused_undispatched(1, FED_NOT_EXPOSED)
                .await;
            fixture.cleanup();
        }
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

    #[tokio::test]
    async fn pairing_computer_watch_is_never_federated_even_when_exposed() {
        let op = crate::PAIRING_COMPUTER_WATCH_OPERATION;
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

    #[tokio::test]
    async fn pairing_qr_watch_is_never_federated_even_when_exposed() {
        let op = crate::PAIRING_QR_WATCH_OPERATION;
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

    #[tokio::test]
    async fn devices_watch_is_never_federated_even_when_exposed() {
        let op = crate::DEVICES_WATCH_OPERATION;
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

    #[tokio::test]
    async fn management_watches_are_never_federated_even_when_exposed() {
        for op in [
            crate::PAIRING_CANDIDATES_WATCH_OPERATION,
            crate::device_approvals::WATCH,
        ] {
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

    // Admission also respects the SDK's module-managed watch lane before dispatch.
    #[tokio::test]
    async fn module_managed_route_refuses_the_25th_watch_before_dispatch() {
        for max in [16_u64, 25, 30, 64] {
            let cap = max.min(24);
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

    #[tokio::test(start_paused = true)]
    async fn reopen_thirteen_watches_across_three_quick_reconnects() {
        let mut fixture = Fixture::new(13);
        for session in 0..4 {
            for id in 0..13 {
                fixture.subscribe(id).await;
                fixture.expect_open(id).await;
            }
            assert_eq!(fixture.limits.live(&fixture.fp()), 13);

            // There are still tokens for a new subscribe, but the live cap holds.
            fixture.subscribe(13).await;
            fixture.expect_refused(13, FED_SUBSCRIPTION_LIMIT).await;
            assert_eq!(fixture.routes.requests().len(), 13);

            fixture.relay.close_session(false).await;
            assert_eq!(fixture.limits.live(&fixture.fp()), 0);
            if session < 3 {
                let next = fixture.reconnect();
                fixture.cleanup();
                fixture = next;
            }
        }
        fixture.cleanup();
    }

    #[tokio::test(start_paused = true)]
    async fn reopen_credits_are_granted_for_session_closed_but_not_unsubscribed() {
        let mut first = Fixture::new(2);
        for id in 0..2 {
            first.subscribe(id).await;
            first.expect_open(id).await;
        }
        first.relay.on_unsubscribe(0).await;
        first.expect_end(0, END_UNSUBSCRIBED).await;
        first.relay.close_session(false).await;
        first.limits.empty_bucket_for_test(&first.fp(), 2);

        let mut next = first.reconnect();
        first.cleanup();
        next.subscribe(0).await;
        next.expect_open(0).await;
        next.subscribe(1).await;
        next.expect_refused(1, FED_SUBSCRIPTION_LIMIT).await;
        assert_eq!(next.routes.requests().len(), 1);
        next.cleanup();
    }

    #[tokio::test(start_paused = true)]
    async fn reopen_credits_survive_idle_sweep_until_sixty_seconds() {
        let mut first = Fixture::new(2);
        for id in 0..2 {
            first.subscribe(id).await;
            first.expect_open(id).await;
        }
        first.relay.close_session(false).await;
        first.routes.wait_closes(1).await;
        assert!(!first.limits.route_open(&first.fp(), MODULE));

        // The bucket refills in four seconds. A new peer then sweeps idle entries.
        tokio::time::advance(Duration::from_secs(4)).await;
        first.limits.empty_bucket_for_test("another peer", 2);
        assert_eq!(first.limits.tracked_peers(), 2);
        tokio::time::advance(Duration::from_secs(55)).await;
        first.limits.empty_bucket_for_test(&first.fp(), 2);

        let mut next = first.reconnect();
        first.cleanup();
        next.subscribe(0).await;
        next.expect_open(0).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        next.subscribe(1).await;
        next.expect_refused(1, FED_SUBSCRIPTION_LIMIT).await;
        assert_eq!(next.routes.requests().len(), 1);
        next.cleanup();
    }

    #[tokio::test(start_paused = true)]
    async fn reopen_credits_keep_only_the_newest_up_to_the_peer_cap() {
        const METER: &str = "meter";
        let expose = vec![operation(MODULE, WATCH), operation(METER, WATCH)];
        let mut first = Fixture::session(
            peer(&expose, 2),
            SubscriptionLimits::new(),
            ScriptedAuthority::verified(expose),
            catalog(
                [MODULE, METER]
                    .into_iter()
                    .map(|name| {
                        module(
                            name,
                            &[(WATCH, Some("watch"))],
                            WireConcurrency::ModuleManaged,
                        )
                    })
                    .collect(),
            ),
        );
        for id in 0..2 {
            first.subscribe(id).await;
            first.expect_open(id).await;
        }
        first.relay.close_session(false).await;

        let mut next = first.reconnect();
        first.cleanup();
        for id in 0..2 {
            next.subscribe_to(id, METER, WATCH, BODY).await;
            next.expect_open(id).await;
        }
        next.relay.close_session(false).await;
        next.limits.empty_bucket_for_test(&next.fp(), 2);

        let mut last = next.reconnect();
        next.cleanup();
        last.subscribe(0).await;
        last.expect_refused_undispatched(0, FED_SUBSCRIPTION_LIMIT)
            .await;
        for id in 1..=2 {
            last.subscribe_to(id, METER, WATCH, BODY).await;
            last.expect_open(id).await;
        }
        last.cleanup();
    }

    #[tokio::test(start_paused = true)]
    async fn reopen_credit_does_not_spare_a_new_watch_from_the_bucket() {
        const OTHER: &str = "usage.get";
        let mut first = Fixture::new(2);
        first.catalog.send_replace(catalog(vec![module(
            MODULE,
            &[(WATCH, Some("watch")), (OTHER, Some("watch"))],
            WireConcurrency::ModuleManaged,
        )]));
        first.subscribe(0).await;
        first.expect_open(0).await;
        first.relay.close_session(false).await;

        let mut next = first.reconnect();
        first.cleanup();
        next.routes.refuse();
        // The first watch spent one token. A different op must spend the other 29.
        for id in 0..29 {
            next.subscribe_to(id, MODULE, OTHER, BODY).await;
            next.expect_refused(id, FED_TARGET_UNAVAILABLE).await;
        }
        next.subscribe_to(29, MODULE, OTHER, BODY).await;
        next.expect_refused(29, FED_SUBSCRIPTION_LIMIT).await;
        assert_eq!(next.routes.requests().len(), 29);

        let mut last = next.reconnect();
        next.cleanup();
        last.subscribe(0).await;
        last.expect_open(0).await;
        last.cleanup();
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

    #[tokio::test(start_paused = true)]
    async fn slow_peer_watch_open_includes_relay_route_lock_before_route_subscribe() {
        let mark = crate::rdv_control::install_test_logger();
        let mut fixture = Fixture::new(16);
        let held = fixture.relay.admit(MODULE, WATCH, BODY).unwrap();
        let exclusive = held.slot.route_lock.write().await;
        fixture.subscribe(1).await;
        tokio::task::yield_now().await;
        assert!(fixture.routes.requests().is_empty());
        tokio::time::advance(Duration::from_millis(1300)).await;
        drop(exclusive);
        fixture.expect_open(1).await;
        let marker = format!(
            "slow request from a peer activity=\"watch open\" module_name={MODULE} operation={WATCH} surface=management peer_id={}",
            fixture.fp()
        );
        let lines = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|record| record.target == "subc" && record.message.starts_with(&marker))
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].level, tracing::Level::INFO);
        assert!(
            lines[0].message.contains("total_ms=1300 "),
            "{}",
            lines[0].message
        );
        assert!(
            lines[0].message.contains("relay_route_lock_ms=1300 "),
            "{}",
            lines[0].message
        );
        let mark = crate::rdv_control::install_test_logger();
        fixture.subscribe(2).await;
        fixture.expect_open(2).await;
        assert!(!crate::rdv_control::test_records_since(mark)
            .iter()
            .any(|record| record.target == "subc" && record.message.starts_with(&marker)));
        drop(held);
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

    fn sharing_unavailable(authority: &mut DispatchAuthoritySnapshot) {
        authority.unavailable_modules =
            Arc::new(std::collections::BTreeSet::from([MODULE.to_string()]));
    }

    // A module whose sharing switches are not known yet (it has not
    // registered again since a restart) answers a transient refusal where its
    // missing grant would otherwise read as "not shared", both at admission
    // and when the verdict appears while the module decides.
    #[tokio::test]
    async fn unavailable_sharing_refuses_target_unavailable_at_admission_and_acceptance() {
        let mut fixture = Fixture::new(16);
        fixture.authority.change(|authority| {
            authority.static_expose = Arc::from([]);
            sharing_unavailable(authority);
        });
        fixture.subscribe(1).await;
        fixture
            .expect_refused_undispatched(1, FED_TARGET_UNAVAILABLE)
            .await;
        // The same exposure without the verdict is a definite refusal.
        fixture
            .authority
            .change(|authority| authority.unavailable_modules = Arc::default());
        fixture.subscribe(2).await;
        fixture
            .expect_refused_undispatched(2, FED_UNKNOWN_MODULE)
            .await;
        fixture.cleanup();

        let mut fixture = Fixture::new(16);
        let accept = fixture.routes.hold();
        fixture.subscribe(1).await;
        fixture.routes.wait_requests(1).await;
        fixture.authority.change(|authority| {
            authority.org_grant_exposure = Some(Arc::from([]));
            sharing_unavailable(authority);
        });
        accept.add_permits(1);
        fixture.expect_refused(1, FED_TARGET_UNAVAILABLE).await;
        assert!(fixture.routes.watch(0).unsubscribed());
        fixture.nothing_sent();
        fixture.cleanup();
    }

    // An open watch whose exposure goes because the module's sharing is not
    // known any more ends `module_restarted`, so the origin may reopen it.
    // Losing standing still ends it `revoked` first.
    #[tokio::test]
    async fn unavailable_sharing_ends_open_watches_module_restarted_unless_revoked() {
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        fixture.authority.change(|authority| {
            authority.static_expose = Arc::from([]);
            sharing_unavailable(authority);
        });
        fixture.expect_end(1, END_MODULE_RESTARTED).await;
        assert!(probe.unsubscribed());
        fixture.cleanup();

        let mut fixture = Fixture::new(16);
        fixture.open(1).await;
        fixture.authority.change(|authority| {
            authority.effective_verified = false;
            authority.static_expose = Arc::from([]);
            sharing_unavailable(authority);
        });
        fixture.expect_end(1, END_REVOKED).await;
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
        assert_eq!(fixture.limits.live(&fixture.fp()), 0);
        accept.add_permits(1);
        eventually(|| fixture.routes.watch_count() == 1).await;
        eventually(|| fixture.limits.live(&fixture.fp()) == 0).await;
        assert!(fixture.routes.watch(0).unsubscribed());
        fixture.relay.on_unsubscribe(1).await;
        fixture.nothing_sent();
        fixture.cleanup();
    }

    #[tokio::test]
    async fn pending_watch_stops_before_dispatch_on_cancel_or_session_close() {
        for close_session in [false, true] {
            let mut fixture = Fixture::new(1);
            let fp = fixture.fp();
            let initial = fixture.relay.admit(MODULE, WATCH, BODY).unwrap();
            let lock = Arc::clone(&initial.slot.route_lock);
            let closing_route = lock.write().await;
            drop(initial);
            fixture.subscribe(1).await;
            tokio::task::yield_now().await;
            assert_eq!(fixture.limits.live(&fp), 1);
            assert!(fixture.routes.requests().is_empty());

            if close_session {
                fixture.relay.close_session(false).await;
            } else {
                fixture.relay.on_unsubscribe(1).await;
                fixture.expect_refused(1, FED_CANCELLED).await;
            }
            assert_eq!(
                fixture.limits.live(&fp),
                0,
                "pending slot must return before route unlock (close_session={close_session})"
            );
            drop(closing_route);
            eventually(|| !fixture.limits.route_open(&fp, MODULE)).await;
            let _after_dispatch = lock.write().await;
            assert!(fixture.routes.requests().is_empty());
            fixture.nothing_sent();
            fixture.cleanup();
        }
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

    impl Fixture {
        /// The next frame must end `id` with `reason`, after its ended row and
        /// after the module side and the limits were released.
        async fn expect_end(&mut self, id: u64, reason: &str) -> Sent {
            let sent = self.next().await;
            assert_eq!(
                sent.header,
                FedHeader::End {
                    id,
                    reason: reason.to_string()
                }
            );
            assert_eq!(
                sent.audit.last(),
                Some(&(DECISION_ENDED.to_string(), Some(reason.to_string()))),
                "the ended row must exist before end is sent"
            );
            sent
        }

        async fn expect_notice(&mut self, id: u64) -> Vec<u8> {
            let sent = self.next().await;
            assert_eq!(sent.header, FedHeader::Notice { id });
            sent.body
        }

        /// Open subscription `id` and return its module side.
        async fn open(&mut self, id: u64) -> Arc<super::test_support::WatchProbe> {
            let index = self.routes.watch_count();
            self.subscribe(id).await;
            self.expect_open(id).await;
            self.routes.watch(index)
        }
    }

    fn module_error_body(code: &str, message: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"code": code, "message": message})).unwrap()
    }

    // The module's notices reach the peer unchanged and in the order it sent
    // them, binary and empty bodies included.
    #[tokio::test]
    async fn notices_are_relayed_byte_for_byte_in_order() {
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        let bodies: [&[u8]; 4] = [br#"{"v":1}"#, b"", &[0, 159, 255, 10], br#"{"v":2}"#];
        for body in bodies {
            probe.notify(body.to_vec());
        }
        for body in bodies {
            assert_eq!(fixture.expect_notice(1).await, body);
        }
        fixture.nothing_sent();
        fixture.cleanup();
    }

    // A notice that could never fit, in the relay queue or in one frame the
    // peer accepts, ends the subscription `lagged` instead of being skipped.
    #[tokio::test]
    async fn a_notice_too_large_for_the_queue_or_the_peer_ends_lagged() {
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        probe.notify(b"small".to_vec());
        assert_eq!(fixture.expect_notice(1).await, b"small");
        probe.notify(vec![b'x'; RELAY_QUEUE_BYTES + 1]);
        let sent = fixture.expect_end(1, END_LAGGED).await;
        assert_eq!(sent.live, 0, "the slot is released before end");
        assert!(probe.unsubscribed(), "the module side is unsubscribed");
        fixture.nothing_sent();
        fixture.cleanup();

        // Within the queue's budget but above the peer's body cap.
        let expose = vec![operation(MODULE, WATCH)];
        let (store, dir) = temp_store();
        let (sent_tx, sent) = mpsc::unbounded_channel();
        let limits = SubscriptionLimits::new();
        let peer = peer(&expose, 16);
        let wire: Arc<dyn SubscriptionWire> = Arc::new(RecordingWire {
            sent: sent_tx,
            dir: dir.clone(),
            limits: Arc::clone(&limits),
            peer_fp: peer.public_key.fingerprint(),
        });
        let mut fixture = Fixture::with_wire(
            peer,
            limits,
            ScriptedAuthority::verified(expose),
            quota_catalog(WireConcurrency::ModuleManaged),
            (store, dir),
            (wire, sent),
            1024,
        );
        let probe = fixture.open(1).await;
        probe.notify(vec![b'y'; 1024]);
        assert_eq!(fixture.expect_notice(1).await.len(), 1024);
        probe.notify(vec![b'y'; 1025]);
        fixture.expect_end(1, END_LAGGED).await;
        assert!(probe.unsubscribed());
        fixture.nothing_sent();
        fixture.cleanup();
    }

    // The SDK dropping the subscription because callosum fell behind is the
    // same as the relay queue overflowing.
    #[tokio::test]
    async fn sdk_backpressure_ends_lagged() {
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        probe.end(ModuleWatchEnd::Backpressure);
        let sent = fixture.expect_end(1, END_LAGGED).await;
        assert_eq!(sent.live, 0);
        fixture.cleanup();
    }

    // A module error is relayed as `end {module_error}` with the body
    // rewrapped like a call's error terminal: a module-authored `fed_` code
    // becomes a serving-authored `executor_error`, any other code is relayed
    // verbatim.
    #[tokio::test]
    async fn module_error_end_rewraps_reserved_codes_and_relays_others() {
        let mut fixture = Fixture::new(16);
        let forged = fixture.open(1).await;
        let plain = fixture.open(2).await;
        forged.end(ModuleWatchEnd::ModuleError(module_error_body(
            "fed_not_exposed",
            "forged",
        )));
        let sent = fixture.expect_end(1, END_MODULE_ERROR).await;
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "code": "executor_error",
                "message": "module used a reserved federation error code",
                "detail": {"code": "fed_not_exposed", "message": "forged"},
            })
        );
        let original = module_error_body("quota_unavailable", "try later");
        plain.end(ModuleWatchEnd::ModuleError(original.clone()));
        let sent = fixture.expect_end(2, END_MODULE_ERROR).await;
        assert_eq!(
            sent.body, original,
            "a module's own code is relayed verbatim"
        );
        // The ended row records the relayed error's code and message, as a
        // call's module error row does, so the reason is visible without the
        // phone's help.
        let detail = |id| {
            full_audit_rows(&fixture.dir, id)
                .into_iter()
                .find(|row| row.decision == DECISION_ENDED)
                .expect("ended row")
                .detail
        };
        assert_eq!(
            detail(1).as_deref(),
            Some("executor_error: module used a reserved federation error code")
        );
        assert_eq!(detail(2).as_deref(), Some("quota_unavailable: try later"));
        fixture.nothing_sent();
        fixture.cleanup();
    }

    // A module error body larger than the peer accepts is replaced by the
    // `fed_body_too_large` body a call terminal gets, so the frame stays a
    // valid `module_error` end within the peer's cap.
    #[tokio::test]
    async fn over_cap_module_error_body_becomes_body_too_large() {
        const CAP: u64 = 256;
        let expose = vec![operation(MODULE, WATCH)];
        let (store, dir) = temp_store();
        let (sent_tx, sent) = mpsc::unbounded_channel();
        let limits = SubscriptionLimits::new();
        let peer = peer(&expose, 16);
        let wire: Arc<dyn SubscriptionWire> = Arc::new(RecordingWire {
            sent: sent_tx,
            dir: dir.clone(),
            limits: Arc::clone(&limits),
            peer_fp: peer.public_key.fingerprint(),
        });
        let mut fixture = Fixture::with_wire(
            peer,
            limits,
            ScriptedAuthority::verified(expose),
            quota_catalog(WireConcurrency::ModuleManaged),
            (store, dir),
            (wire, sent),
            CAP,
        );
        let probe = fixture.open(1).await;
        let original = module_error_body("quota_unavailable", &"m".repeat(300));
        let original_len = original.len();
        probe.end(ModuleWatchEnd::ModuleError(original));
        let sent = fixture.expect_end(1, END_MODULE_ERROR).await;
        assert!(sent.body.len() as u64 <= CAP);
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "code": "fed_body_too_large",
                "message": format!(
                    "result ({original_len} bytes) exceeds the peer's advertised cap ({CAP})"
                ),
            })
        );
        fixture.cleanup();
    }

    // Once a subscription has ended, later triggers for it do nothing: the
    // first reason is the only one recorded and sent.
    #[tokio::test]
    async fn the_first_end_trigger_fixes_the_reason() {
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        assert!(fixture.relay.end(1, END_NOT_EXPOSED).await);
        fixture.expect_end(1, END_NOT_EXPOSED).await;
        assert!(!fixture.relay.end(1, END_REVOKED).await);
        fixture.relay.on_unsubscribe(1).await;
        fixture.relay.end_all(END_ROTATING).await;
        tokio::task::yield_now().await;
        fixture.nothing_sent();
        assert_eq!(
            audit_rows(&fixture.dir, 1)
                .iter()
                .filter(|(decision, _)| decision == DECISION_ENDED)
                .count(),
            1
        );
        assert!(probe.unsubscribed());
        fixture.cleanup();
    }

    // A profile reload or an org-grant change that withdraws the operation,
    // or a catalog change after which it is no longer a watch, ends the live
    // subscription `not_exposed`. Other subscriptions are untouched.
    #[tokio::test]
    async fn losing_exposure_or_the_watch_marker_ends_not_exposed() {
        // Static exposure narrowed, as a profile reload does.
        let mut fixture = Fixture::new(16);
        fixture.open(1).await;
        fixture
            .authority
            .change(|authority| authority.static_expose = Arc::from([]));
        fixture.expect_end(1, END_NOT_EXPOSED).await;
        fixture.cleanup();

        // An org grant that exposes nothing, as a reconcile publishes.
        let mut fixture = Fixture::new(16);
        fixture.open(1).await;
        fixture
            .authority
            .change(|authority| authority.org_grant_exposure = Some(Arc::from([])));
        fixture.expect_end(1, END_NOT_EXPOSED).await;
        fixture.cleanup();

        // The module's catalog stops marking the operation as a watch.
        let mut fixture = Fixture::new(16);
        fixture.open(1).await;
        fixture.catalog.send_replace(catalog(vec![module(
            MODULE,
            &[(WATCH, None)],
            WireConcurrency::ModuleManaged,
        )]));
        fixture.expect_end(1, END_NOT_EXPOSED).await;
        fixture.cleanup();

        // A change that leaves the operation exposed ends nothing.
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        fixture.authority.change(|_| {});
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        fixture.nothing_sent();
        assert!(!probe.unsubscribed());
        fixture.cleanup();
    }

    // The peer losing standing while its session stays up ends the
    // subscription `revoked`: a soft membership downgrade, a change of its
    // device class, or the loss of verification.
    #[tokio::test]
    async fn soft_membership_device_class_or_verification_loss_ends_revoked() {
        type Trigger = fn(&ScriptedAuthority);
        let triggers: [(&str, Trigger); 3] = [
            ("soft membership downgrade", |authority| {
                authority.refuse_membership()
            }),
            ("device class downgrade", |authority| {
                authority.set_device_class(Some("sim"))
            }),
            ("verification lost", |authority| {
                authority.change(|authority| authority.effective_verified = false)
            }),
        ];
        for (name, trigger) in triggers {
            let mut fixture = Fixture::new(16);
            let probe = fixture.open(1).await;
            trigger(&fixture.authority);
            let sent = fixture.expect_end(1, END_REVOKED).await;
            assert_eq!(sent.live, 0, "{name}: limits released before end");
            assert!(probe.unsubscribed(), "{name}: module side released");
            fixture.nothing_sent();
            fixture.cleanup();
        }
    }

    // When the session is torn down without a terminal (a tombstone, a hard
    // fence, a key change, the transport closing), the subscriptions get no
    // frame, but their module sides are released and each gets a
    // `session_closed` row.
    #[tokio::test]
    async fn a_closed_session_ends_subscriptions_without_frames() {
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        fixture.authority.tear_down_session();
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        fixture.nothing_sent();
        assert!(
            !probe.unsubscribed(),
            "teardown is left to the session close"
        );
        fixture.relay.close_session(false).await;
        assert!(probe.unsubscribed());
        assert_eq!(fixture.limits.live(&fixture.fp()), 0);
        assert_eq!(
            audit_rows(&fixture.dir, 1).last(),
            Some(&(
                DECISION_ENDED.to_string(),
                Some(END_SESSION_CLOSED.to_string())
            ))
        );
        fixture.routes.wait_closes(1).await;
        fixture.nothing_sent();
        fixture.cleanup();
    }

    // The daemon's drain notice ends every subscription `draining`.
    // Subscriptions are not counted in the Busy gauge, so they never hold
    // the drain open.
    #[tokio::test]
    async fn the_daemon_drain_ends_every_subscription_draining() {
        let mark = crate::rdv_control::install_test_logger();
        let mut fixture = Fixture::new(16);
        fixture.open(1).await;
        fixture.open(2).await;
        assert_eq!(fixture.drain.ledgered_in_flight(), 0);
        assert!(fixture.drain.begin_draining());
        let mut ended = Vec::new();
        for _ in 0..2 {
            let sent = fixture.next().await;
            match sent.header {
                FedHeader::End { id, reason } if reason == END_DRAINING => ended.push(id),
                other => panic!("expected end draining, got {other:?}"),
            }
        }
        ended.sort_unstable();
        assert_eq!(ended, [1, 2]);
        let mut draining_logs: Vec<_> = fixture
            .log_lines(mark)
            .into_iter()
            .filter(|line| line.contains("reason=draining"))
            .collect();
        draining_logs.sort();
        assert_eq!(
            draining_logs,
            vec![
                fixture.end_line(1, END_DRAINING),
                fixture.end_line(2, END_DRAINING)
            ]
        );
        fixture.subscribe(3).await;
        fixture.expect_refused(3, FED_TARGET_UNAVAILABLE).await;
        fixture.cleanup();
    }

    // A key rotation ends every subscription `rotating`. One the module has
    // not accepted yet is refused once it does, and none opens after.
    #[tokio::test]
    async fn rotation_ends_every_subscription_and_opens_no_more() {
        let mut fixture = Fixture::new(16);
        let open = fixture.open(1).await;
        let accept = fixture.routes.hold();
        fixture.subscribe(2).await;
        fixture.routes.wait_requests(2).await;
        fixture.relay.end_all(END_ROTATING).await;
        fixture.expect_end(1, END_ROTATING).await;
        assert!(open.unsubscribed());
        accept.add_permits(1);
        fixture.expect_refused(2, FED_TARGET_UNAVAILABLE).await;
        eventually(|| fixture.routes.watch_count() == 2).await;
        assert!(fixture.routes.watch(1).unsubscribed());
        accept.add_permits(1);
        fixture.subscribe(3).await;
        fixture.expect_refused(3, FED_TARGET_UNAVAILABLE).await;
        assert_eq!(
            fixture.routes.requests().len(),
            2,
            "a subscribe after the rotation is refused before dispatch"
        );
        assert_eq!(fixture.limits.live(&fixture.fp()), 0);
        fixture.cleanup();
    }

    /// The phone's end of a real session: it reads frames only when asked,
    /// so leaving it alone plays a phone that stopped reading.
    struct Phone {
        stream: tokio::io::DuplexStream,
        noise: fed_core::transport::NoiseSession,
        assembler: fed_core::frame::FrameAssembler,
        pending: VecDeque<fed_core::frame::FedFrame>,
        _events: mpsc::Receiver<fed_core::session::SessionEvent>,
        _driver: tokio::task::JoinHandle<()>,
    }

    impl Phone {
        async fn next(&mut self) -> fed_core::frame::FedFrame {
            loop {
                if let Some(frame) = self.pending.pop_front() {
                    return frame;
                }
                let mut plaintext = Vec::new();
                tokio::time::timeout(
                    Duration::from_secs(30),
                    self.noise.recv_chunk(&mut self.stream, &mut plaintext),
                )
                .await
                .expect("the phone received no frame")
                .expect("the session's records decrypt");
                self.pending
                    .extend(self.assembler.feed(&plaintext).expect("valid frames"));
            }
        }

        /// The next frame that is not a keepalive.
        async fn next_frame(&mut self) -> fed_core::frame::FedFrame {
            loop {
                let frame = self.next().await;
                if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                    return frame;
                }
            }
        }
    }

    /// A relay on a real session whose transport buffers only `capacity`
    /// bytes, so a phone that stops reading blocks the session's writes
    /// almost at once.
    async fn real_session_fixture(capacity: usize) -> (Fixture, SessionHandle, Phone) {
        use fed_core::session::{
            HelloParams, NegotiatedSession, SessionDriver, FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1,
        };
        let callosum = DeviceKeypair::generate().unwrap();
        let phone = DeviceKeypair::generate().unwrap();
        let (mut local, mut remote) = tokio::io::duplex(capacity);
        let pins = [callosum.public()];
        let (noise, phone_noise) = tokio::join!(
            fed_core::transport::initiate(
                &mut local,
                std::sync::Arc::new(callosum.clone()),
                phone.public()
            ),
            fed_core::transport::respond(&mut remote, std::sync::Arc::new(phone.clone()), &pins)
        );
        let features = vec![
            FEATURE_MGMT_V1.to_string(),
            FEATURE_SUBSCRIBE_V1.to_string(),
        ];
        // Keepalives and staleness are far beyond the test's lifetime.
        let negotiated = NegotiatedSession {
            peer_max_subscriptions: Some(16),
            version: 1,
            peer_max_body_bytes: PEER_MAX_BODY_BYTES,
            peer_max_in_flight: 64,
            peer_keepalive_interval_ms: 600_000,
            peer_incarnation: INCARNATION.to_string(),
            peer_ledger_epoch: "phone-ledger".to_string(),
            peer_features: features.clone(),
            peer_offered_features: features.clone(),
            peer_connection_attempt_id: None,
            peer_announcement: Default::default(),
            peer_session_kind: Default::default(),
            peer_bridge_id: None,
            quantum_safe: false,
            peer_app_version: None,
        };
        let ours = HelloParams {
            max_body_bytes: PEER_MAX_BODY_BYTES,
            max_in_flight: 64,
            max_subscriptions: 16,
            keepalive_interval_ms: 600_000,
            incarnation: "callosum-incarnation".to_string(),
            ledger_epoch: "callosum-ledger".to_string(),
            device_name: "callosum".to_string(),
            features,
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        };
        let (driver, handle, events) = SessionDriver::new(local, noise.unwrap(), negotiated, ours);
        let driver = tokio::spawn(driver.run());
        let expose = vec![operation(MODULE, WATCH)];
        let limits = SubscriptionLimits::new();
        let (_unused, sent) = mpsc::unbounded_channel();
        let wire: Arc<dyn SubscriptionWire> = Arc::new(handle.clone());
        let fixture = Fixture::with_wire(
            peer(&expose, 16),
            limits,
            ScriptedAuthority::verified(expose),
            quota_catalog(WireConcurrency::StatelessParallel),
            temp_store(),
            (wire, sent),
            PEER_MAX_BODY_BYTES,
        );
        let phone = Phone {
            stream: remote,
            noise: phone_noise.unwrap(),
            assembler: fed_core::frame::FrameAssembler::new(PEER_MAX_BODY_BYTES as usize),
            pending: VecDeque::new(),
            _events: events,
            _driver: driver,
        };
        (fixture, handle, phone)
    }

    impl Fixture {
        /// Open `id` on a real session, reading its `open` as the phone.
        async fn open_on(
            &self,
            phone: &mut Phone,
            id: u64,
        ) -> Arc<super::test_support::WatchProbe> {
            let index = self.routes.watch_count();
            self.subscribe(id).await;
            assert_eq!(phone.next_frame().await.header, FedHeader::Open { id });
            self.routes.watch(index)
        }
    }

    /// A notice body naming its subscription and sequence, padded so a few
    /// notices fill the session's tiny transport buffer.
    fn numbered_notice(id: u64, seq: usize) -> Vec<u8> {
        let mut body = format!("{id}:{seq}:").into_bytes();
        body.resize(2048, b'.');
        body
    }

    fn notice_number(body: &[u8]) -> (u64, usize) {
        let text = std::str::from_utf8(body).unwrap();
        let mut parts = text.split(':');
        let id = parts.next().unwrap().parse().unwrap();
        let seq = parts.next().unwrap().parse().unwrap();
        (id, seq)
    }

    // With the phone not reading and sixteen subscriptions holding full
    // relay queues, a call terminal still reaches the wire with at most the
    // one notice already being written ahead of it. The subscription that
    // overflowed ends `lagged`, and no notice of it follows that `end`; every
    // other subscription's notices arrive complete and in order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_call_terminal_overtakes_sixteen_full_notice_queues() {
        const SUBSCRIPTIONS: u64 = 16;
        const LAGGING: u64 = 1;
        let (fixture, handle, mut phone) = real_session_fixture(1024).await;
        let mut probes = Vec::new();
        for id in 1..=SUBSCRIPTIONS {
            probes.push(fixture.open_on(&mut phone, id).await);
        }
        // The phone stops reading. The other subscriptions fill their queues
        // first, which also fills the notice lane and the transport, so
        // nothing more can drain. Only then does the lagging subscription get
        // more notices than its queue holds. Notifying it first let it drain
        // into the still-empty lane and transport and never overflow, on hosts
        // that schedule its relay before the other notifies.
        for (index, probe) in probes.iter().enumerate().skip(1) {
            let id = index as u64 + 1;
            for seq in 0..RELAY_QUEUE_NOTICES {
                probe.notify(numbered_notice(id, seq));
            }
        }
        eventually(|| probes[1..].iter().all(|probe| probe.all_taken())).await;
        for seq in 0..RELAY_QUEUE_NOTICES + 9 {
            probes[0].notify(numbered_notice(LAGGING, seq));
        }
        // The lagging subscription's module side stops at the overflow.
        eventually(|| probes[0].unsubscribed()).await;
        handle
            .send(OutboundFrame {
                header_json: fed_core::session::call_frame_header(
                    INCARNATION,
                    7,
                    "response",
                    false,
                    true,
                    false,
                ),
                body: br#"{"ok":true}"#.to_vec(),
            })
            .await
            .unwrap();
        // The phone reads again.
        let mut notices_before_terminal = None;
        let mut notices = 0;
        let mut lagged_ended = false;
        let mut seen: HashMap<u64, Vec<usize>> = HashMap::new();
        let expected = (SUBSCRIPTIONS - 1) as usize * RELAY_QUEUE_NOTICES;
        while notices_before_terminal.is_none()
            || !lagged_ended
            || seen
                .iter()
                .filter(|(id, _)| **id != LAGGING)
                .map(|(_, seqs)| seqs.len())
                .sum::<usize>()
                < expected
        {
            let frame = phone.next_frame().await;
            match frame.header {
                FedHeader::CallFrame { .. } => notices_before_terminal = Some(notices),
                FedHeader::End { id, reason } => {
                    assert_eq!((id, reason.as_str()), (LAGGING, END_LAGGED));
                    lagged_ended = true;
                }
                FedHeader::Notice { id } => {
                    assert!(
                        !(id == LAGGING && lagged_ended),
                        "a notice followed its subscription's end"
                    );
                    assert_eq!(notice_number(&frame.body).0, id);
                    seen.entry(id)
                        .or_default()
                        .push(notice_number(&frame.body).1);
                    notices += 1;
                }
                other => panic!("unexpected frame {other:?}"),
            }
        }
        assert!(
            notices_before_terminal.unwrap() <= 1,
            "{} notices reached the wire ahead of the call terminal",
            notices_before_terminal.unwrap()
        );
        for id in 1..=SUBSCRIPTIONS {
            let seqs = seen.remove(&id).unwrap_or_default();
            if id == LAGGING {
                assert!(
                    seqs.iter().copied().eq(0..seqs.len()),
                    "the lagging subscription's notices were thinned: {seqs:?}"
                );
            } else {
                assert!(
                    seqs.iter().copied().eq(0..RELAY_QUEUE_NOTICES),
                    "subscription {id} lost or reordered notices: {seqs:?}"
                );
            }
        }
        fixture.cleanup();
    }

    // Notice slots are handed out one subscription at a time: a subscription
    // that queued a few notices behind another's long backlog is not starved
    // until that backlog is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn notice_slots_are_filled_round_robin() {
        let (fixture, _handle, mut phone) = real_session_fixture(1024).await;
        let busy = fixture.open_on(&mut phone, 1).await;
        let quiet = fixture.open_on(&mut phone, 2).await;
        for seq in 0..20 {
            busy.notify(numbered_notice(1, seq));
        }
        eventually(|| busy.all_taken()).await;
        for seq in 0..2 {
            quiet.notify(numbered_notice(2, seq));
        }
        eventually(|| quiet.all_taken()).await;
        let mut order = Vec::new();
        while order.len() < 22 {
            let frame = phone.next_frame().await;
            assert!(matches!(frame.header, FedHeader::Notice { .. }));
            order.push(notice_number(&frame.body));
        }
        let last_busy = order.iter().rposition(|(id, _)| *id == 1).unwrap();
        let last_quiet = order.iter().rposition(|(id, _)| *id == 2).unwrap();
        assert!(
            last_quiet < last_busy,
            "the quiet subscription waited for the whole backlog: {order:?}"
        );
        fixture.cleanup();
    }

    // When the module ends with StreamEnd or an Error, the notices it sent
    // before ending are all written before `end`, even if the phone was not
    // reading when the module ended.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stream_end_writes_the_queued_notices_before_end() {
        for (end, reason) in [
            (ModuleWatchEnd::Completed, END_COMPLETED),
            (
                ModuleWatchEnd::ModuleError(module_error_body("quota_gone", "bye")),
                END_MODULE_ERROR,
            ),
        ] {
            let (fixture, _handle, mut phone) = real_session_fixture(1024).await;
            let probe = fixture.open_on(&mut phone, 1).await;
            for seq in 0..20 {
                probe.notify(numbered_notice(1, seq));
            }
            probe.end(end);
            // The limits are released as the end begins, before it waits for
            // the phone to take the queued notices.
            eventually(|| fixture.limits.live(&fixture.fp()) == 0).await;
            for seq in 0..20 {
                let frame = phone.next_frame().await;
                assert_eq!(frame.header, FedHeader::Notice { id: 1 }, "{reason}");
                assert_eq!(notice_number(&frame.body), (1, seq), "{reason}");
            }
            let frame = phone.next_frame().await;
            assert_eq!(
                frame.header,
                FedHeader::End {
                    id: 1,
                    reason: reason.to_string()
                }
            );
            fixture.cleanup();
        }
    }

    // An unsubscribe while the phone is not reading frees the module's route
    // credit and the limits at once, before `end` is written. The queued
    // notices are discarded: at most the one already being written precedes
    // `end`, and none follows it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsubscribe_releases_the_module_route_before_end_reaches_a_stalled_phone() {
        let (fixture, _handle, mut phone) = real_session_fixture(1024).await;
        let probe = fixture.open_on(&mut phone, 1).await;
        for seq in 0..20 {
            probe.notify(numbered_notice(1, seq));
        }
        eventually(|| probe.all_taken()).await;
        fixture.relay.on_unsubscribe(1).await;
        assert!(
            probe.unsubscribed(),
            "module side released before end is written"
        );
        assert_eq!(fixture.limits.live(&fixture.fp()), 0);
        fixture.routes.wait_closes(1).await;
        let mut notices_before_end = 0;
        loop {
            let frame = phone.next_frame().await;
            match frame.header {
                FedHeader::Notice { id: 1 } => notices_before_end += 1,
                FedHeader::End { id: 1, reason } => {
                    assert_eq!(reason, END_UNSUBSCRIBED);
                    break;
                }
                other => panic!("unexpected frame {other:?}"),
            }
        }
        assert!(
            notices_before_end <= 1,
            "{notices_before_end} discarded notices were written before end"
        );
        // Nothing of id 1 follows its end: the next frame is a later one.
        fixture.relay.on_unsubscribe(1).await;
        let second = fixture.open_on(&mut phone, 2).await;
        drop(second);
        fixture.cleanup();
    }

    /// Every column of one `fed_audit` row except the timestamp and hashes.
    #[derive(Debug, PartialEq)]
    struct AuditRow {
        peer_fingerprint: String,
        incarnation: String,
        seq: u64,
        module: String,
        tool: String,
        decision: String,
        outcome: Option<String>,
        duration_ms: Option<u64>,
        detail: Option<String>,
    }

    fn full_audit_rows(dir: &Path, id: u64) -> Vec<AuditRow> {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT peer_fingerprint, incarnation, seq, module, tool, decision,
                        outcome, duration_ms, detail
                 FROM fed_audit WHERE incarnation = ?1 AND seq = ?2 ORDER BY row_id ASC",
            )
            .unwrap();
        statement
            .query_map(rusqlite::params![INCARNATION, id as i64], |row| {
                Ok(AuditRow {
                    peer_fingerprint: row.get(0)?,
                    incarnation: row.get(1)?,
                    seq: row.get::<_, i64>(2)? as u64,
                    module: row.get(3)?,
                    tool: row.get(4)?,
                    decision: row.get(5)?,
                    outcome: row.get(6)?,
                    duration_ms: row.get::<_, Option<i64>>(7)?.map(|ms| ms as u64),
                    detail: row.get(8)?,
                })
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    impl Fixture {
        /// The row this fixture's relay writes for `id` with `decision`,
        /// `outcome` and `duration_ms`.
        fn row(
            &self,
            id: u64,
            decision: &str,
            outcome: Option<&str>,
            duration_ms: Option<u64>,
        ) -> AuditRow {
            AuditRow {
                peer_fingerprint: self.fp(),
                incarnation: INCARNATION.to_string(),
                seq: id,
                module: MODULE.to_string(),
                tool: WATCH.to_string(),
                decision: decision.to_string(),
                outcome: outcome.map(str::to_string),
                duration_ms,
                detail: None,
            }
        }

        /// `peers.<name>` of the health snapshot:
        /// (`subscriptions_live`, `subscription_ends_lagged`,
        /// `subscription_ends_module_restarted`).
        fn health_counts(&self) -> (u64, u64, u64) {
            let snapshot = self.health.snapshot();
            let peer = &snapshot["peers"][&self.peer.name];
            let count = |key: &str| {
                peer[key]
                    .as_u64()
                    .unwrap_or_else(|| panic!("health has no peers.{}.{key}", self.peer.name))
            };
            (
                count("subscriptions_live"),
                count("subscription_ends_lagged"),
                count("subscription_ends_module_restarted"),
            )
        }

        /// The `subscription` log lines about this fixture's peer since `mark`.
        fn log_lines(&self, mark: usize) -> Vec<String> {
            let peer = format!("peer_id={}", self.fp());
            crate::rdv_control::test_records_since(mark)
                .into_iter()
                .filter(|record| record.target == "subscription" && record.message.contains(&peer))
                .map(|record| {
                    assert_eq!(record.level, tracing::Level::INFO, "{}", record.message);
                    record.message
                })
                .collect()
        }

        fn open_line(&self, id: u64) -> String {
            format!(
                "fed subscription open peer_id={} module_name={MODULE} operation={WATCH} subscription_id={id}",
                self.fp()
            )
        }

        fn end_line(&self, id: u64, reason: &str) -> String {
            format!(
                "fed subscription end peer_id={} module_name={MODULE} operation={WATCH} subscription_id={id} reason={reason}",
                self.fp()
            )
        }
    }

    // Opening writes the opened row with every column, counts the
    // subscription live in health and logs one open line. Notices add no
    // row and no log line, and their bodies are recorded nowhere. A refusal
    // writes its own row with the code and logs the refusal.
    #[tokio::test]
    async fn refusal_diagnostics_for_subscription_admission_and_no_notice_records() {
        let mark = crate::rdv_control::install_test_logger();
        let mut fixture = Fixture::new(16);
        assert_eq!(fixture.health_counts(), (0, 0, 0));
        let probe = fixture.open(1).await;
        assert_eq!(
            full_audit_rows(&fixture.dir, 1),
            vec![fixture.row(1, DECISION_OPENED, None, None)]
        );
        assert_eq!(fixture.health_counts(), (1, 0, 0));
        let marker = format!("notice-marker-{}", &fixture.fp()[..8]);
        for _ in 0..3 {
            probe.notify(marker.clone().into_bytes());
            assert_eq!(fixture.expect_notice(1).await, marker.as_bytes());
        }
        assert_eq!(
            full_audit_rows(&fixture.dir, 1).len(),
            1,
            "notices write no audit row"
        );
        fixture.subscribe_to(2, "other", WATCH, BODY).await;
        fixture.expect_refused(2, FED_UNKNOWN_MODULE).await;
        assert_eq!(
            full_audit_rows(&fixture.dir, 2),
            vec![AuditRow {
                module: "other".to_string(),
                detail: Some(r#"{"code":"fed_unknown_module"}"#.into()),
                ..fixture.row(2, DECISION_REFUSED, Some(FED_UNKNOWN_MODULE), None)
            }]
        );
        assert_eq!(
            fixture.health_counts(),
            (1, 0, 0),
            "a refusal is never live"
        );
        let peer_fp = fixture.fp();
        let name = fed_core::pairing::display_safe(&fixture.peer.name);
        assert_eq!(fixture.log_lines(mark), vec![fixture.open_line(1), format!(
            "fed subscription refused peer_id={peer_fp} name={name} module_name=other operation={WATCH} code=fed_unknown_module"
        )]);
        assert_eq!(
            fixture.store.verify_audit_chain().unwrap(),
            crate::store::AuditChainState::Intact
        );
        assert!(
            !crate::rdv_control::test_records_since(mark)
                .iter()
                .any(|record| record.message.contains(&marker)),
            "notice bodies are never logged"
        );
        let conn = rusqlite::Connection::open(fixture.dir.join("store.db")).unwrap();
        let recorded: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM fed_audit
                 WHERE instr(module || tool || decision || coalesce(outcome, '')
                             || coalesce(detail, ''), ?1) > 0",
                [&marker],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(recorded, 0, "notice bodies are never recorded");
        fixture.cleanup();
    }

    // A `lagged` end writes the ended row with the reason and the time the
    // subscription was open, takes it off the live count and counts the
    // lagged end. A tunnel transition carries the counts forward.
    #[tokio::test(start_paused = true)]
    async fn lagged_end_records_its_row_health_counter_and_log_line() {
        let mark = crate::rdv_control::install_test_logger();
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        let _other = fixture.open(2).await;
        assert_eq!(fixture.health_counts(), (2, 0, 0));
        tokio::time::advance(Duration::from_millis(1500)).await;
        probe.notify(vec![b'x'; RELAY_QUEUE_BYTES + 1]);
        fixture.expect_end(1, END_LAGGED).await;
        let rows = full_audit_rows(&fixture.dir, 1);
        let duration_ms = rows.last().and_then(|row| row.duration_ms);
        assert!(
            duration_ms.is_some_and(|ms| ms >= 1500),
            "the ended row records how long the subscription was open: {duration_ms:?}"
        );
        assert_eq!(
            rows,
            vec![
                fixture.row(1, DECISION_OPENED, None, None),
                fixture.row(1, DECISION_ENDED, Some(END_LAGGED), duration_ms),
            ]
        );
        assert_eq!(fixture.health_counts(), (1, 1, 0));
        fixture
            .health
            .set_for_peer(fixture.peer.public_key, &fixture.peer.name, "dialing");
        fixture.health.set_dormant_for_peer(
            fixture.peer.public_key,
            &fixture.peer.name,
            std::time::Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(
            fixture.health_counts(),
            (1, 1, 0),
            "tunnel transitions keep the subscription counts"
        );
        assert_eq!(
            fixture.log_lines(mark),
            vec![
                fixture.open_line(1),
                fixture.open_line(2),
                fixture.end_line(1, END_LAGGED),
            ]
        );
        fixture.cleanup();
    }

    // A `module_restarted` end writes its ended row and counts the restart.
    #[tokio::test]
    async fn module_restarted_end_records_its_row_health_counter_and_log_line() {
        let mark = crate::rdv_control::install_test_logger();
        let mut fixture = Fixture::new(16);
        let probe = fixture.open(1).await;
        probe.end(ModuleWatchEnd::Lost("module reconnected".to_string()));
        fixture.expect_end(1, END_MODULE_RESTARTED).await;
        let rows = full_audit_rows(&fixture.dir, 1);
        let duration_ms = rows.last().and_then(|row| row.duration_ms);
        assert!(duration_ms.is_some(), "ended rows carry duration_ms");
        assert_eq!(
            rows,
            vec![
                fixture.row(1, DECISION_OPENED, None, None),
                fixture.row(1, DECISION_ENDED, Some(END_MODULE_RESTARTED), duration_ms),
            ]
        );
        assert_eq!(fixture.health_counts(), (0, 0, 1));
        fixture.health.set_for_peer(
            fixture.peer.public_key,
            &fixture.peer.name,
            "closed:transport",
        );
        assert_eq!(fixture.health_counts(), (0, 0, 1));
        assert_eq!(
            fixture.log_lines(mark),
            vec![
                fixture.open_line(1),
                format!(
                    "the module side of a subscription was lost peer_id={} name={} subscription_id=1 detail=\"module reconnected\"",
                    fixture.fp(),
                    fixture.peer.name
                ),
                fixture.end_line(1, END_MODULE_RESTARTED),
            ]
        );
        fixture.cleanup();
    }

    // A session that is gone ends its subscriptions without frames, but each
    // still gets its `session_closed` row and log line and leaves the live
    // count. Neither end counter moves.
    #[tokio::test]
    async fn session_close_records_rows_health_and_log_lines_without_frames() {
        let mark = crate::rdv_control::install_test_logger();
        let mut fixture = Fixture::new(16);
        fixture.open(1).await;
        fixture.open(2).await;
        assert_eq!(fixture.health_counts(), (2, 0, 0));
        fixture.relay.close_session(false).await;
        fixture.nothing_sent();
        for id in [1, 2] {
            let rows = full_audit_rows(&fixture.dir, id);
            let duration_ms = rows.last().and_then(|row| row.duration_ms);
            assert!(duration_ms.is_some(), "ended rows carry duration_ms");
            assert_eq!(
                rows,
                vec![
                    fixture.row(id, DECISION_OPENED, None, None),
                    fixture.row(id, DECISION_ENDED, Some(END_SESSION_CLOSED), duration_ms),
                ]
            );
        }
        assert_eq!(fixture.health_counts(), (0, 0, 0));
        assert_eq!(
            fixture.log_lines(mark),
            vec![
                fixture.open_line(1),
                fixture.open_line(2),
                fixture.end_line(1, END_SESSION_CLOSED),
                fixture.end_line(2, END_SESSION_CLOSED),
            ]
        );
        fixture.cleanup();
    }

    /// A relay whose watch routes go through a real SDK consumer to the
    /// scripted daemon, so the subscription ending path runs end to end:
    /// the relay unsubscribes (a Cancel frame), the last subscription's slot
    /// closes the watch route (a route GOODBYE), and the SDK lets the route go.
    struct RealRouteRelay {
        relay: Arc<SubscriptionRelay>,
        sent: mpsc::UnboundedReceiver<Sent>,
        dispatch: Arc<ConsumerDispatchShared>,
        daemon: crate::subc::scripted_daemon::ScriptedDaemon,
        drain: Arc<ServingDrain>,
        /// Held so the relay's catalog watch stays open.
        _catalog: watch::Sender<CatalogWatchValue>,
        limits: Arc<SubscriptionLimits>,
        peer_fp: String,
        store: Arc<FedStore>,
        dir: PathBuf,
        /// The subscription request the module side received.
        request: subc_protocol::Frame,
    }

    impl RealRouteRelay {
        /// Open subscription 1 on the real route.
        async fn open(label: &str) -> Self {
            Self::open_as(label, crate::roster::DeviceClass::Phone).await
        }

        async fn open_as(label: &str, class: crate::roster::DeviceClass) -> Self {
            Self::open_as_with_pin_capability(label, class, false).await
        }

        async fn open_as_with_pin_capability(
            label: &str,
            class: crate::roster::DeviceClass,
            target_pins: bool,
        ) -> Self {
            use crate::subc::scripted_daemon as script;
            use subc_protocol::FrameType;
            let (dispatch, mut daemon) =
                script::start_with_pin_capability(label, false, target_pins).await;
            let expose = vec![operation(MODULE, WATCH)];
            let peer = peer(&expose, 16);
            let peer_fp = peer.public_key.fingerprint();
            let limits = SubscriptionLimits::new();
            let (store, dir) = temp_store();
            let (sent_tx, mut sent) = mpsc::unbounded_channel();
            let wire: Arc<dyn SubscriptionWire> = Arc::new(RecordingWire {
                sent: sent_tx,
                dir: dir.clone(),
                limits: Arc::clone(&limits),
                peer_fp: peer_fp.clone(),
            });
            let routes: Arc<dyn WatchRoutes> = Arc::new(PeerWatchRoutes::new(
                Arc::clone(&dispatch),
                Arc::new(move || {
                    BindIdentity::new(
                        format!("fed-{}:peer", class.as_str()),
                        format!("s{WATCH_ROUTE_SESSION_SUFFIX}"),
                    )
                }),
            ));
            let drain = ServingDrain::new();
            let local = quota_catalog(WireConcurrency::ModuleManaged)
                .unwrap()
                .unwrap();
            let local = (*local).clone().with_test_registrations();
            let expected_pin = target_pins.then(|| local.target_pin(MODULE).unwrap());
            let (catalog, catalog_rx) = watch::channel(Some(Ok(Arc::new(local))));
            let health = Arc::new(HealthState::default());
            health.set_for_peer(peer.public_key, &peer.name, "established");
            let authority = ScriptedAuthority::verified(expose);
            authority.current.lock().unwrap().device_class = Some(class);
            authority.set_device_class(Some(class.as_str()));
            let relay = SubscriptionRelay::new(
                RelayParts {
                    peer,
                    incarnation: INCARNATION.to_string(),
                    peer_max_body_bytes: PEER_MAX_BODY_BYTES,
                    wire,
                    store: Arc::clone(&store),
                    authority,
                    drain: Arc::clone(&drain),
                    catalog: catalog_rx,
                    limits: Arc::clone(&limits),
                    health,
                    routes,
                },
                None,
            );
            relay
                .on_subscribe(1, MODULE.to_string(), WATCH.to_string(), BODY.to_vec())
                .await;
            let open = daemon.next_of(FrameType::Request).await;
            assert_eq!(open.header.channel, 0);
            let body: serde_json::Value = serde_json::from_slice(&open.body).unwrap();
            assert_eq!(body["op"], "route.open");
            assert_eq!(
                body.get("expect_target"),
                expected_pin
                    .map(|pin| serde_json::to_value(pin).unwrap())
                    .as_ref()
            );
            daemon.send(script::reply(
                FrameType::Response,
                0,
                0,
                open.header.corr,
                serde_json::to_vec(&subc_control::ClientControlResponse::RouteOpen {
                    route_channel: script::FIRST_ROUTE_CHANNEL,
                    route_epoch: script::ROUTE_EPOCH,
                    request_window: None,
                    watch_window: None,
                })
                .unwrap(),
            ));
            let request = daemon.next_of(subc_protocol::FrameType::Request).await;
            assert_eq!(
                request.header.channel,
                crate::subc::scripted_daemon::FIRST_ROUTE_CHANNEL,
                "the subscription travels on the watch route"
            );
            let opened = tokio::time::timeout(Duration::from_secs(30), sent.recv())
                .await
                .expect("the relay sent no open")
                .expect("the relay's wire is gone");
            assert_eq!(opened.header, FedHeader::Open { id: 1 });
            Self {
                relay,
                sent,
                dispatch,
                daemon,
                drain,
                _catalog: catalog,
                limits,
                peer_fp,
                store,
                dir,
                request,
            }
        }

        async fn expect_end(&mut self, reason: &str) {
            let ended = tokio::time::timeout(Duration::from_secs(30), self.sent.recv())
                .await
                .expect("the relay sent no end")
                .expect("the relay's wire is gone");
            assert_eq!(
                ended.header,
                FedHeader::End {
                    id: 1,
                    reason: reason.to_string()
                }
            );
        }

        /// Wait for the module side to be cancelled and the watch route to be
        /// closed and let go by the SDK.
        async fn expect_route_released(&mut self) {
            let cancel = self.daemon.next_of(subc_protocol::FrameType::Cancel).await;
            assert_eq!(
                (cancel.header.channel, cancel.header.corr),
                (self.request.header.channel, self.request.header.corr),
                "the held request is cancelled"
            );
            let goodbye = self.daemon.next_of(subc_protocol::FrameType::Goodbye).await;
            assert_eq!(goodbye.header.channel, self.request.header.channel);
            // The relay forgets the route only after the SDK's close returned,
            // which is after the SDK let the route go.
            let limits = Arc::clone(&self.limits);
            let peer_fp = self.peer_fp.clone();
            eventually(move || !limits.route_open(&peer_fp, MODULE)).await;
        }

        /// A frame on the subscription's route, as the daemon would relay it.
        fn send_on_route(&self, ty: subc_protocol::FrameType) {
            self.daemon.send(crate::subc::scripted_daemon::reply(
                ty,
                self.request.header.channel,
                self.request.header.epoch,
                self.request.header.corr,
                Vec::new(),
            ));
        }

        async fn wait_route_frames(&self, count: u64) {
            tokio::time::timeout(Duration::from_secs(30), async {
                while self.dispatch.dropped_frame_counts().route_frames < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the SDK did not count the dropped route frames");
        }

        fn cleanup(self) {
            drop(self.relay);
            drop(self.store);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn pin_capable_daemon_opens_and_closes_the_same_watch_route() {
        let mut fixture = RealRouteRelay::open_as_with_pin_capability(
            "pinned-watch",
            crate::roster::DeviceClass::Phone,
            true,
        )
        .await;
        fixture.relay.on_unsubscribe(1).await;
        fixture.expect_end(END_UNSUBSCRIBED).await;
        fixture.expect_route_released().await;
        fixture.cleanup();
    }

    #[tokio::test]
    async fn pin_capable_daemon_refuses_an_unpinnable_watch_before_dispatch() {
        let mut fixture = Fixture::new(16);
        fixture.routes.require_target_pins();
        fixture.subscribe(1).await;
        fixture
            .expect_refused_undispatched(1, FED_TARGET_UNAVAILABLE)
            .await;
        fixture.cleanup();
    }

    #[tokio::test]
    async fn app_watch_stays_open_after_unchanged_authority_recheck() {
        let mut fixture =
            RealRouteRelay::open_as("app-watch", crate::roster::DeviceClass::App).await;
        fixture.relay.reevaluate().await;
        fixture.daemon.send(crate::subc::scripted_daemon::reply(
            subc_protocol::FrameType::StreamData,
            fixture.request.header.channel,
            fixture.request.header.epoch,
            fixture.request.header.corr,
            br#"{"event":"first"}"#.to_vec(),
        ));
        let notice = tokio::time::timeout(Duration::from_secs(30), fixture.sent.recv())
            .await
            .expect("app watch must receive its first notice")
            .unwrap();
        assert_eq!(notice.header, FedHeader::Notice { id: 1 });
        assert_eq!(notice.body, br#"{"event":"first"}"#);
        fixture.relay.on_unsubscribe(1).await;
        fixture.expect_end(END_UNSUBSCRIBED).await;
        fixture.expect_route_released().await;
        fixture.cleanup();
    }

    /// The daemon's drain ends the subscription `draining`, callosum closes
    /// the watch route, and the daemon's own drain GOODBYE for that route
    /// crosses callosum's: the SDK no longer holds the route and counts the
    /// GOODBYE as a dropped route frame. That frame is explained by the route
    /// callosum closed, so it is a late frame logged at DEBUG, not a WARN.
    #[tokio::test]
    async fn the_daemons_goodbye_crossing_callosums_drain_close_is_a_late_frame() {
        let mut fixture = RealRouteRelay::open("drain-goodbye").await;
        let mut watch = crate::subc::DroppedFrameWatch::new(
            fixture.dispatch.dropped_frame_counts(),
            fixture.dispatch.route_endings(),
        );
        assert!(fixture.drain.begin_draining());
        fixture.expect_end(END_DRAINING).await;
        fixture.expect_route_released().await;
        fixture.send_on_route(subc_protocol::FrameType::Goodbye);
        fixture.wait_route_frames(1).await;
        let report = watch.sample(
            fixture.dispatch.dropped_frame_counts(),
            fixture.dispatch.route_endings(),
        );
        assert_eq!(report.late_route_frames, 1);
        assert_eq!(report.unexplained_route_frames, 0);
        let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::DEBUG);
        log.during(|| crate::runtime::log_dropped_frames(&report));
        assert!(
            log.records()
                .iter()
                .all(|record| record.level == tracing::Level::DEBUG),
            "a frame for a route callosum closed must not warn: {}",
            log.text()
        );
        fixture.cleanup();
    }

    /// The phone unsubscribes; callosum cancels the held request and closes
    /// the watch route. The module's answer to the cancel was already on its
    /// way, reaches the SDK after it let the route go, and is counted as a
    /// dropped route frame. The subscription had already ended, so nothing is
    /// lost, and the report explains the frame instead of warning.
    #[tokio::test]
    async fn a_module_answer_to_a_cancelled_subscription_is_a_late_frame() {
        let mut fixture = RealRouteRelay::open("cancel-answer").await;
        let mut watch = crate::subc::DroppedFrameWatch::new(
            fixture.dispatch.dropped_frame_counts(),
            fixture.dispatch.route_endings(),
        );
        fixture.relay.on_unsubscribe(1).await;
        fixture.expect_end(END_UNSUBSCRIBED).await;
        fixture.expect_route_released().await;
        fixture.send_on_route(subc_protocol::FrameType::StreamEnd);
        fixture.wait_route_frames(1).await;
        let report = watch.sample(
            fixture.dispatch.dropped_frame_counts(),
            fixture.dispatch.route_endings(),
        );
        assert_eq!(report.late_route_frames, 1);
        assert_eq!(report.unexplained_route_frames, 0);
        let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::DEBUG);
        log.during(|| crate::runtime::log_dropped_frames(&report));
        assert!(
            log.records()
                .iter()
                .all(|record| record.level == tracing::Level::DEBUG),
            "a frame for a route callosum closed must not warn: {}",
            log.text()
        );
        fixture.cleanup();
    }
}
