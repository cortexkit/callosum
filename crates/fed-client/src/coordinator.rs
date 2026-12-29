//! Ownership of the client's in-flight origin work and per-peer mutation lane.

use std::{
    collections::HashMap,
    error::Error,
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
    time::Duration,
};

use fed_core::{
    cpair::MachineId,
    frame::{CallFrameKind, EffectRef},
    identity::PublicKey,
    session::{
        CatalogCreditPool, NegotiatedSession, ReceiveClock, SessionDriver, SessionHandle,
        SessionSendError,
    },
    time::{SleepClock, SystemSleepClock},
};
#[cfg(test)]
use fed_core::{frame::ConfirmedRange, session::OutboundFrame};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{
        watch, Mutex as AsyncMutex, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard,
        OwnedSemaphorePermit, RwLock, Semaphore,
    },
    task::{JoinError, JoinHandle},
    time::{sleep, timeout},
};

use crate::{
    dial::{DirectConnector, TcpConnector},
    ledgered_terminal_disposition,
    link_check::Liveness,
    nonsettling_terminal,
    origin::{ChangeOrder, OriginWire, RecoveryReplies, SessionWaiters},
    recovery::{
        follow_live_effect, reconcile_peer, Asked, EffectStatusQueryPacer, LiveFollowUp,
        LiveReconcile, PendingStatusQueries, ReconcileResult, RecoveryContext, RecoveryPermit,
        RecoverySettlement,
    },
    work::Work,
    ClientStore, LedgeredTerminalDisposition, MutationVerdict, PeerEpoch, SettlementTransition,
    StoreError, Terminal, UnrecordedSettlement, WatchSession,
};

pub(crate) const QUEUE_TIMEOUT: Duration = Duration::from_secs(10);
const CATALOG_BODY_BUDGET: usize = 8 * 1024 * 1024;
/// The pauses before the library asks again about a change that the computer is
/// still working on. The computer holds each answer for up to 3 seconds by
/// itself.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(15);
/// The bye a session gets when the coordinator shuts down.
pub(crate) const SHUTDOWN_BYE: &str = "fed_shutdown";

#[derive(Default)]
pub(crate) struct CatalogHistory {
    // Keep the latest watermark across ordinary reconnects and keep older ones
    // only while their sessions are live. The host owns peer removal: when
    // admission or retirement observes removal, it erases the peer. An offline
    // peer removed without another dial may retain one entry until the coordinator drops.
    peers: Mutex<HashMap<String, CatalogIncarnations>>,
}

#[derive(Default)]
struct CatalogIncarnations {
    latest: String,
    by_id: HashMap<String, CatalogIncarnation>,
}

#[derive(Default)]
struct CatalogIncarnation {
    highwater: Arc<Mutex<Option<u64>>>,
    live: usize,
}

impl CatalogIncarnations {
    fn observe(&mut self, incarnation: &str) -> &mut CatalogIncarnation {
        if !self.by_id.contains_key(incarnation) {
            self.latest.clear();
            self.latest.push_str(incarnation);
            self.by_id.retain(|_, entry| entry.live > 0);
        }
        self.by_id.entry(incarnation.to_owned()).or_default()
    }
}

impl CatalogHistory {
    fn lease(
        self: &Arc<Self>,
        peer: &str,
        incarnation: &str,
    ) -> Result<CatalogLease, CoordinatorError> {
        let mut peers = self
            .peers
            .lock()
            .map_err(|_| CoordinatorError::LaneUnavailable)?;
        let entry = peers
            .entry(peer.to_owned())
            .or_default()
            .observe(incarnation);
        entry.live = entry
            .live
            .checked_add(1)
            .ok_or(CoordinatorError::LaneUnavailable)?;
        Ok(CatalogLease {
            history: Arc::downgrade(self),
            peer: peer.to_owned(),
            incarnation: incarnation.to_owned(),
            highwater: Arc::clone(&entry.highwater),
        })
    }

    pub(crate) fn remove_peer(&self, peer: &str) {
        if let Ok(mut peers) = self.peers.lock() {
            peers.remove(peer);
        }
    }
}

pub(crate) struct CatalogLease {
    history: Weak<CatalogHistory>,
    peer: String,
    incarnation: String,
    pub(crate) highwater: Arc<Mutex<Option<u64>>>,
}

impl Drop for CatalogLease {
    fn drop(&mut self) {
        let Some(history) = self.history.upgrade() else {
            return;
        };
        let Ok(mut peers) = history.peers.lock() else {
            return;
        };
        let Some(peer) = peers.get_mut(&self.peer) else {
            return;
        };
        let Some(entry) = peer.by_id.get_mut(&self.incarnation) else {
            return;
        };
        // A removed peer may have paired again and acquired a different slot.
        if !Arc::ptr_eq(&entry.highwater, &self.highwater) {
            return;
        }
        entry.live -= 1;
        if entry.live == 0 && peer.latest != self.incarnation {
            peer.by_id.remove(&self.incarnation);
        }
    }
}

/// Origin work was stopped or could not be established safely.
#[derive(Debug)]
pub enum CoordinatorError {
    /// The coordinator is shutting down and accepts no new work.
    Stopped,
    /// A cloud refusal ended the link permanently for this account.
    Terminal(crate::renewal::TerminalReason),
    /// A local task panicked or was cancelled before producing a result.
    TaskFailed(JoinError),
    /// A store operation failed.
    Store(StoreError),
    /// An unsettled log forbids installing a session without `effects-v1`.
    FeatureDowngrade,
    /// The session did not negotiate `effects-v1` for a mutation.
    EffectsUnsupported,
    /// An older intent is still unsettled and requires reconciliation.
    RecoveryRequired,
    /// The session closed or recovery did not establish an authoritative log.
    Recovery(ReconcileResult),
    /// This session is no longer the coordinator's mutation session for the peer.
    SessionReplaced,
    /// An ordinary leaf link or a departure already owns the peer's connection slot.
    LeafConnectionBusy,
    /// A settlement conflicted with the durable log.
    SettlementConflict,
    /// The session's writer did not accept the frame before its queue deadline.
    WriteTimedOut,
    /// The session rejected the frame without accepting it for writing.
    Send(SessionSendError),
    /// The mutation was already used for a write, or has not accepted a live reply.
    InvalidMutationState,
    /// The live terminal is an interruption, not a durable dispatch outcome.
    NonSettling {
        /// The peer's wire error code.
        code: String,
        /// The peer's explanatory message.
        message: String,
    },
    /// The in-process lane registry cannot be read safely.
    LaneUnavailable,
}

impl fmt::Display for CoordinatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("client coordinator stopped"),
            Self::Terminal(reason) => write!(f, "cloud link stopped: {reason:?}"),
            Self::TaskFailed(e) => write!(f, "client work failed: {e}"),
            Self::Store(e) => write!(f, "client store failed: {e}"),
            Self::FeatureDowngrade => {
                f.write_str("effects-v1 is required while mutations are unsettled")
            }
            Self::EffectsUnsupported => f.write_str("session did not negotiate effects-v1"),
            Self::RecoveryRequired => f.write_str("earlier mutations need recovery"),
            Self::Recovery(result) => write!(f, "session recovery did not complete: {result:?}"),
            Self::SessionReplaced => f.write_str("session was replaced"),
            Self::LeafConnectionBusy => f.write_str("another leaf connection owns the peer"),
            Self::SettlementConflict => {
                f.write_str("settlement conflicts with the durable send log")
            }
            Self::WriteTimedOut => f.write_str("session write queue deadline elapsed"),
            Self::Send(e) => write!(f, "session refused the frame: {e:?}"),
            Self::InvalidMutationState => f.write_str("mutation is not in the required state"),
            Self::NonSettling { code, message } => write!(f, "{code}: {message}"),
            Self::LaneUnavailable => f.write_str("mutation lane registry is unavailable"),
        }
    }
}

impl Error for CoordinatorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(e) => Some(e),
            Self::TaskFailed(e) => Some(e),
            _ => None,
        }
    }
}

impl From<StoreError> for CoordinatorError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Check an authenticated hello before installing a session, using the blocking
/// pool. A refusal must be sent as `fed_feature_downgrade` before any query or call.
pub async fn check_feature_stability<S: ClientStore>(
    store: Arc<S>,
    peer: String,
    supports_effects: bool,
) -> Result<(), CoordinatorError> {
    feature_stability(&Arc::default(), store, peer, supports_effects).await
}

async fn feature_stability<S: ClientStore>(
    work: &Arc<Work>,
    store: Arc<S>,
    peer: String,
    supports_effects: bool,
) -> Result<(), CoordinatorError> {
    let unsettled = work.blocking(move || store.has_unsettled(&peer)).await??;
    if unsettled && !supports_effects {
        return Err(CoordinatorError::FeatureDowngrade);
    }
    Ok(())
}

/// The single origin work coordinator for one identity and durable store.
///
/// Do not run two coordinators against the same identity and store. To replace
/// the coordinator, await [`Self::shutdown`] before opening the next one.
/// Dropping it signals the same stop without waiting for any work to finish.
pub struct ClientCoordinator<S> {
    pub(crate) store: Arc<S>,
    pub(crate) work: Arc<Work>,
    pub(crate) pairing: Arc<crate::remote_pairing::ActivePairing>,
    lanes: Mutex<HashMap<String, Arc<PeerLane>>>,
    pub(crate) catalog_history: Arc<CatalogHistory>,
    pub(crate) catalog_credits: CatalogCreditPool,
    pub(crate) connector: Arc<dyn DirectConnector>,
    pub(crate) left_out: crate::routed::LeftOut,
    pub(crate) sleep_clock: Arc<dyn SleepClock>,
    pub(crate) proof: Option<Arc<dyn crate::proof::AppProof>>,
}

/// How many changes to one computer may be out at once, if it allows that many.
const MAX_CHANGES: u32 = 4;
/// The permits of [`PeerLane::places`] and of [`PeerLane::ordinary`]. Each
/// change takes an equal share of them, and an installation takes all. The
/// number divides by every count up to [`MAX_CHANGES`], so that the shares of a
/// computer that allows fewer changes come out even. It is large, so that each
/// change that is still running after a restart of the app gets at least one,
/// however many there are. With more of them than places, their shares are
/// smaller, and the next change goes out as soon as they leave it its own.
const ALL_PERMITS: u32 = 12_000;

/// How many permits one of `count` changes takes.
fn share(count: u32) -> u32 {
    ALL_PERMITS / count.max(1)
}

/// What orders the changes of this device to one computer.
///
/// A change takes its turn, then its share of `ordinary`, then its place, then
/// `send`. Whoever has a place never asks for another one. Everything that
/// holds a part of the lane also holds the `Arc` of the lane, because
/// [`ClientCoordinator::peer_lane`] removes a lane that nobody holds.
struct PeerLane {
    // A departure is exclusive with ordinary leaf acquisition, starting before
    // the dial: a new authenticated connection can replace one at the peer.
    leaf_connections: Arc<RwLock<()>>,
    /// Each change holds a place from before its number is taken until its row
    /// is settled, or its session is over. An installation takes all places at
    /// once. The semaphore is fair, so a waiting installation keeps new changes
    /// out.
    places: Arc<Semaphore>,
    /// Bounds the changes that are out in turn, so that they leave one place
    /// to [`ChangeOrder::Now`].
    ordinary: Arc<Semaphore>,
    /// One lock for each name of [`ChangeOrder::InTurn`] that is in use.
    turns: Mutex<HashMap<String, Weak<AsyncMutex<()>>>>,
    /// Held by one change from the wait for room in the send queue until its
    /// frame is queued. The computer refuses a number below one that it has
    /// seen, so the frames have to go out in the order of their numbers.
    send: Arc<AsyncMutex<()>>,
    /// The turn and the share of `ordinary` of each change that let go of its
    /// place without a settled row. The next finished installation frees them,
    /// or hands them on if the computer still works on the change. If this can't
    /// be read any more, a turn may be lost, and no session opens on this lane.
    unsettled: Mutex<HashMap<EffectRef, ChangeTurn>>,
    gate: watch::Sender<Gate>,
    /// The newest session. It isn't kept alive from here.
    newest: Mutex<Weak<OriginWire>>,
    replies: Arc<RecoveryReplies>,
    /// The clock of the newest session that asks for the outcomes of earlier
    /// changes. A change that waits for its outcome follows it.
    receiving: watch::Sender<Option<ReceiveClock>>,
    /// The questions about all changes share the computer's one allowance.
    pacer: Arc<EffectStatusQueryPacer>,
}

/// Which session of a peer may send changes.
#[derive(Clone, Copy, Default)]
struct Gate {
    /// The number of the newest session whose installation finished.
    generation: u64,
    /// A change let go of its place without a settled row. Only recovery can
    /// tell what became of it, so no change goes out before the next finished
    /// installation.
    needs_recovery: bool,
    /// How many installations wait for the places.
    installing: usize,
}

/// What a change keeps even while it has no session, until its row is settled.
struct ChangeTurn {
    _turn: Option<OwnedMutexGuard<()>>,
    _ordinary: Option<OwnedSemaphorePermit>,
}

impl Default for PeerLane {
    fn default() -> Self {
        let permits = || Arc::new(Semaphore::new(ALL_PERMITS as usize));
        Self {
            leaf_connections: Arc::default(),
            places: permits(),
            ordinary: permits(),
            turns: Mutex::default(),
            send: Arc::default(),
            unsettled: Mutex::default(),
            gate: watch::Sender::default(),
            newest: Mutex::default(),
            replies: Arc::default(),
            receiving: watch::Sender::default(),
            pacer: Arc::default(),
        }
    }
}

pub(crate) struct LeafReservation<G> {
    _guard: G,
    _lane: Arc<PeerLane>,
}

impl PeerLane {
    fn turn(&self, name: String) -> Result<Arc<AsyncMutex<()>>, CoordinatorError> {
        let mut turns = self
            .turns
            .lock()
            .map_err(|_| CoordinatorError::LaneUnavailable)?;
        turns.retain(|_, turn| turn.strong_count() > 0);
        if let Some(turn) = turns.get(&name).and_then(Weak::upgrade) {
            return Ok(turn);
        }
        let turn = Arc::default();
        turns.insert(name, Arc::downgrade(&turn));
        Ok(turn)
    }

    async fn take(
        permits: &Arc<Semaphore>,
        count: u32,
    ) -> Result<OwnedSemaphorePermit, CoordinatorError> {
        Arc::clone(permits)
            .acquire_many_owned(count)
            .await
            .map_err(|_| CoordinatorError::LaneUnavailable)
    }

    /// Whether the lane is needed although nobody holds it. One whose turns
    /// can't be read stays, too: a fresh lane in its place would let changes
    /// overtake each other.
    fn keeps_turns(&self) -> bool {
        self.unsettled
            .lock()
            .map_or(true, |turns| !turns.is_empty())
    }
}

/// Tells the changes that are only followed up that a new session wants their
/// places.
struct Installing(Arc<PeerLane>);

impl Installing {
    fn new(lane: &Arc<PeerLane>) -> Self {
        lane.gate.send_modify(|gate| gate.installing += 1);
        Self(Arc::clone(lane))
    }
}

impl Drop for Installing {
    fn drop(&mut self) {
        self.0.gate.send_modify(|gate| gate.installing -= 1);
    }
}

/// All places of a lane, held by an installation and by its store work. At its
/// end, the installation gives some to the changes that are still running.
struct Installation {
    places: Mutex<OwnedSemaphorePermit>,
    _lane: Arc<PeerLane>,
}

impl Installation {
    fn split(&self, count: u32) -> Option<OwnedSemaphorePermit> {
        self.places.lock().ok()?.split(count as usize)
    }
}

/// A change's place in its peer's lane, with everything the change waited for
/// except the lock on sending. The task that follows the change holds it, and
/// so does each store job, because both can outlive the caller.
struct ChangePlace {
    session: OriginSession,
    /// This change, once the store may have a row of it.
    effect: OnceLock<EffectRef>,
    settled: AtomicBool,
    turn: Option<ChangeTurn>,
    _place: OwnedSemaphorePermit,
}

impl ChangePlace {
    /// Nothing more is to be done about the change on this session, so its end
    /// is no reason to replace the session.
    fn settled(&self) {
        self.settled.store(true, Ordering::Release);
    }
}

/// A change that goes without a settled row leaves it to recovery. This is
/// decided here and not where a change ends, so that it also holds for a panic
/// and for a store that saved the row and still reported an error.
impl Drop for ChangePlace {
    fn drop(&mut self) {
        if *self.settled.get_mut() {
            return;
        }
        let Some(effect) = self.effect.take() else {
            return;
        };
        // The place itself is freed after this, so the next change and the next
        // installation see both.
        let lane = &self.session.lane;
        if let (Some(turn), Ok(mut turns)) = (self.turn.take(), lane.unsettled.lock()) {
            turns.insert(effect, turn);
        }
        lane.gate.send_modify(|gate| gate.needs_recovery = true);
        // During shutdown the driver still has to write its goodbye. A session
        // that rotates takes no new change any more, and other calls still wait
        // for their answers on it. Its successor takes all places and stops the
        // writer of this session before it asks about the row.
        if !self.session.work.is_stopped() && !self.session.is_rotating() {
            self.session.handle.fence();
        }
    }
}

/// The right to send the next change of a peer.
#[derive(Clone)]
pub(crate) struct MutationSlot {
    place: Arc<ChangePlace>,
    _send: Arc<OwnedMutexGuard<()>>,
}

/// An authenticated origin session that completed its installation barrier.
#[derive(Clone)]
pub struct OriginSession {
    pub(crate) handle: SessionHandle,
    pub(crate) leaf_peer: Option<PublicKey>,
    pub(crate) liveness: Option<Liveness>,
    peer: PeerEpoch,
    effects: bool,
    generation: u64,
    /// How many changes this session's computer lets us have out.
    max_changes: u32,
    lane: Arc<PeerLane>,
    work: Arc<Work>,
    pub(crate) origin: Arc<OriginWire>,
    pub(crate) watches: Arc<WatchSession>,
    pub(crate) terminal: Arc<std::sync::OnceLock<crate::renewal::TerminalReason>>,
}

impl OriginSession {
    /// The authenticated destination facts recorded with mutations on this session.
    pub fn peer_epoch(&self) -> &PeerEpoch {
        &self.peer
    }

    /// Why an installed cloud link ended permanently, if known. Ordinary
    /// transport loss is not a terminal cloud refusal.
    pub fn terminal_reason(&self) -> Option<crate::renewal::TerminalReason> {
        self.terminal.get().cloned()
    }

    pub(crate) fn installation_generation(&self) -> u64 {
        self.generation
    }

    /// The clock of the session on which this peer's recovery runs, now and
    /// after each reconnect.
    pub(crate) fn recovery_clock(&self) -> watch::Receiver<Option<ReceiveClock>> {
        self.lane.receiving.subscribe()
    }

    #[cfg(test)]
    pub(crate) fn a_change_is_sending(&self) -> bool {
        self.lane.send.try_lock().is_err()
    }

    /// Check that a change may go out on this session now.
    pub(crate) fn check_takes_changes(&self) -> Result<(), CoordinatorError> {
        let gate = *self.lane.gate.borrow();
        if self.generation != gate.generation {
            return Err(CoordinatorError::SessionReplaced);
        }
        if gate.needs_recovery {
            return Err(CoordinatorError::RecoveryRequired);
        }
        if !self.accepting_calls() {
            return Err(CoordinatorError::Recovery(ReconcileResult::SessionClosed));
        }
        Ok(())
    }

    /// Wait until no change can go out on this session any more, because its
    /// changes were left to recovery or another session took over.
    async fn takes_no_more_changes(&self) {
        let mut gate = self.lane.gate.subscribe();
        // The lane, and with it the sender, lives as long as this session.
        let _ = gate
            .wait_for(|gate| gate.needs_recovery || gate.generation != self.generation)
            .await;
    }

    /// Whether a later session is open and has asked about the changes of this
    /// one. A change that still has no outcome then is still running.
    pub(crate) fn has_open_successor(&self) -> bool {
        let gate = self.lane.gate.borrow();
        gate.generation != self.generation && !gate.needs_recovery
    }
}

impl<S: ClientStore> ClientCoordinator<S> {
    /// Open an origin coordinator. This constructor performs no store I/O.
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            work: Arc::default(),
            pairing: Arc::default(),
            lanes: Mutex::default(),
            catalog_history: Arc::default(),
            catalog_credits: CatalogCreditPool::new(CATALOG_BODY_BUDGET),
            connector: Arc::new(TcpConnector),
            left_out: Default::default(),
            sleep_clock: Arc::new(SystemSleepClock),
            proof: None,
        }
    }

    /// Let the app prove that it is a genuine release build, in each session and
    /// in remote pairing. Set it before the first session or pairing is opened.
    /// Without it, no proof is sent.
    pub fn with_proof(mut self, proof: Arc<dyn crate::proof::AppProof>) -> Self {
        self.proof = Some(proof);
        self
    }

    #[cfg(test)]
    pub(crate) fn catalog_history_incarnations(&self, peer: &str) -> usize {
        self.catalog_history
            .peers
            .lock()
            .unwrap()
            .get(peer)
            .map_or(0, |peer| peer.by_id.len())
    }

    #[cfg(test)]
    pub(crate) fn has_lane(&self, peer: &str) -> bool {
        self.lanes.lock().unwrap().contains_key(peer)
    }

    /// Read the machine name bound to the peer's pin. This does not require a
    /// live session. See [`ClientStore::peer_machine_id`] for where it comes from.
    pub async fn peer_machine_id(
        &self,
        peer: PublicKey,
    ) -> Result<Option<MachineId>, CoordinatorError> {
        self.store_call(move |store| store.peer_machine_id(peer))
            .await
    }

    /// Fence new work and wait for origin writes and started store work to end.
    /// Safe to call repeatedly. The coordinator cannot be restarted afterward.
    pub async fn shutdown(&self) {
        self.work.drain().await;
    }

    /// Run a synchronous store operation without stalling the async reader.
    /// An operation that started remains tracked even if this future is dropped.
    pub(crate) async fn store_call<T, F>(&self, operation: F) -> Result<T, CoordinatorError>
    where
        F: FnOnce(&S) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let store = Arc::clone(&self.store);
        Ok(self.work.blocking(move || operation(&store)).await??)
    }

    /// Start the single reader/writer for a client-owned transport. Shutdown
    /// ends the session with `fed_shutdown`, written after the frames already
    /// queued on it, and waits for the driver to stop, for at most 10 seconds;
    /// past that the driver is dropped.
    /// Route its events from a separate task; never await store work on that reader.
    pub fn start_driver<T>(
        &self,
        driver: SessionDriver<T>,
    ) -> Result<JoinHandle<()>, CoordinatorError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.start_driver_tracked_by(driver, None)
    }

    pub(crate) fn start_driver_tracked_by<T>(
        &self,
        driver: SessionDriver<T>,
        scope: Option<&Arc<Work>>,
    ) -> Result<JoinHandle<()>, CoordinatorError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let work = Arc::clone(&self.work);
        let goodbye = driver.bye_trigger();
        self.work.spawn_tracked_by(scope, async move {
            let run = driver.run();
            tokio::pin!(run);
            tokio::select! {
                biased;
                () = work.stopping() => {}
                () = &mut run => return,
            }
            // Tell the peer why the session ends instead of dropping the
            // transport. The bye queues behind frames already queued, and the
            // driver writes them within its own write deadline.
            let _ = timeout(QUEUE_TIMEOUT, async {
                let ((), ()) = tokio::join!(
                    async {
                        let _ = goodbye.bye(SHUTDOWN_BYE).await;
                    },
                    &mut run,
                );
            })
            .await;
        })
    }

    /// Reconcile a newly negotiated session before publishing it for calls.
    /// Its reader must route status results during recovery. The previous
    /// session ends when recovery begins, also if the installation fails later.
    pub(crate) async fn install_session(
        &self,
        peer: String,
        negotiated: &NegotiatedSession,
        handle: SessionHandle,
        pending: PendingStatusQueries,
    ) -> Result<OriginSession, CoordinatorError> {
        self.install_session_with_hooks(
            peer,
            negotiated,
            handle,
            pending,
            RecoveryContext::<(), ()> {
                owner: None,
                admission: Arc::new(()),
            },
        )
        .await
    }

    /// Install a session and deliver recovery settlements to retained waiters.
    /// The runtime hooks are notifications, not an alternative admission path.
    pub(crate) async fn install_session_with_hooks<
        A: crate::RecoveryAccounting,
        O: crate::RecoveryWaiters,
    >(
        &self,
        peer: String,
        negotiated: &NegotiatedSession,
        handle: SessionHandle,
        pending: PendingStatusQueries,
        context: RecoveryContext<A, O>,
    ) -> Result<OriginSession, CoordinatorError> {
        // An installation waiting for recovery still belongs to this incarnation.
        let catalog_lease = self
            .catalog_history
            .lease(&peer, &negotiated.peer_incarnation)?;
        let lane = self.peer_lane(&peer)?;
        let places = {
            let _installing = Installing::new(&lane);
            tokio::select! {
                biased;
                () = self.work.stopping() => return Err(CoordinatorError::Stopped),
                places = PeerLane::take(&lane.places, ALL_PERMITS) => places?,
            }
        };
        let installation = Arc::new(Installation {
            places: Mutex::new(places),
            _lane: Arc::clone(&lane),
        });
        lane.receiving
            .send_replace(Some(handle.receive_clock().clone()));
        let generation = lane
            .gate
            .borrow()
            .generation
            .checked_add(1)
            .ok_or(CoordinatorError::LaneUnavailable)?;
        let supported = negotiated.peer_supports_effects();
        let permit = RecoveryPermit::with_hold(
            Arc::clone(&installation) as _,
            Arc::clone(&self.work),
            Arc::clone(&lane.pacer),
        );
        let stability =
            feature_stability(&self.work, Arc::clone(&self.store), peer.clone(), supported).await;
        if matches!(stability, Err(CoordinatorError::FeatureDowngrade)) {
            self.work
                .run_origin_task(async move {
                    let _permit = permit;
                    if !matches!(
                        timeout(QUEUE_TIMEOUT, handle.bye("fed_feature_downgrade")).await,
                        Ok(Ok(()))
                    ) {
                        handle.fence();
                    }
                })
                .await?;
            return Err(CoordinatorError::FeatureDowngrade);
        }
        stability?;
        // The answers of the computer hold only if nothing of the previous
        // session can reach it any more. No change is out now, so this comes
        // before the first question.
        let previous = lane
            .newest
            .lock()
            .map_err(|_| CoordinatorError::LaneUnavailable)?
            .upgrade();
        if let Some(previous) = previous {
            previous.fence();
        }
        let peer = PeerEpoch {
            fingerprint: peer,
            incarnation: negotiated.peer_incarnation.clone(),
            ledger_epoch: negotiated.peer_ledger_epoch.clone(),
        };
        let still_running = Arc::default();
        if supported {
            let context = RecoveryContext {
                owner: Some(SessionWaiters::new(
                    peer.fingerprint.clone(),
                    Arc::clone(&lane.replies),
                    Arc::clone(&still_running),
                    context.owner,
                )),
                admission: context.admission,
            };
            let result = tokio::select! {
                biased;
                () = self.work.stopping() => return Err(CoordinatorError::Stopped),
                result = reconcile_peer(
                    Arc::clone(&self.store),
                    peer.fingerprint.clone(),
                    peer.ledger_epoch.clone(),
                    handle.clone(),
                    Arc::clone(&pending),
                    context,
                    &permit,
                ) => result,
            };
            // A poisoned epoch only means that a missing record proves nothing
            // there. A new change has a new effect ID and is written once, so
            // the session is safe to use.
            if !matches!(
                result,
                ReconcileResult::Complete | ReconcileResult::CompletePoisoned
            ) {
                if permit.carrier_failed() {
                    handle.fence();
                    return Err(CoordinatorError::Recovery(ReconcileResult::SessionClosed));
                }
                return Err(CoordinatorError::Recovery(result));
            }
        }
        if handle.is_closed() {
            return Err(CoordinatorError::Recovery(ReconcileResult::SessionClosed));
        }
        let origin = Arc::new(OriginWire::new(
            negotiated.clone(),
            handle.clone(),
            catalog_lease,
            Arc::clone(&lane.replies),
            pending,
        ));
        let watches = WatchSession::with_work(handle.clone(), negotiated, Arc::clone(&self.work));
        // The permit still holds all places, so no change sees only a part of
        // this. A failed attempt must not get here.
        *lane
            .newest
            .lock()
            .map_err(|_| CoordinatorError::LaneUnavailable)? = Arc::downgrade(&origin);
        // The turns come last, because an error after this would lose them.
        let still_running = std::mem::take(
            &mut *still_running
                .lock()
                .map_err(|_| CoordinatorError::LaneUnavailable)?,
        );
        let turns = std::mem::take(
            &mut *lane
                .unsettled
                .lock()
                .map_err(|_| CoordinatorError::LaneUnavailable)?,
        );
        lane.gate.send_modify(|gate| {
            gate.generation = generation;
            gate.needs_recovery = false;
        });
        let session = OriginSession {
            handle,
            leaf_peer: None,
            liveness: None,
            peer,
            effects: supported,
            generation,
            max_changes: u32::try_from(negotiated.peer_max_in_flight)
                .map_or(MAX_CHANGES, |allowed| allowed.min(MAX_CHANGES)),
            lane,
            work: Arc::clone(&self.work),
            origin,
            watches,
            terminal: Arc::default(),
        };
        self.follow_up(&session, &installation, still_running, turns);
        Ok(session)
    }

    /// Go on asking about the changes that the computer is still working on, in
    /// the background. Each gets its place among the changes that are out, so
    /// the next installation waits until nobody here asks any more. `turns` that
    /// are left over belong to changes that recovery has settled, and end here.
    fn follow_up(
        &self,
        session: &OriginSession,
        installation: &Installation,
        still_running: Vec<EffectRef>,
        mut turns: HashMap<EffectRef, ChangeTurn>,
    ) {
        let lane = &session.lane;
        let count = u32::try_from(still_running.len()).unwrap_or(ALL_PERMITS);
        let count = share(session.max_changes).min(share(count));
        for effect in still_running {
            let turn = turns.remove(&effect).unwrap_or_else(|| ChangeTurn {
                // Sent before the app was started again. Its order isn't known
                // any more, so it counts like a change in turn.
                _turn: None,
                _ordinary: Arc::clone(&lane.ordinary)
                    .try_acquire_many_owned(share(session.max_changes.saturating_sub(1)))
                    .ok(),
            });
            let Some(place) = installation.split(count) else {
                // Impossible with fewer changes than permits. The next session
                // asks about this one.
                if let Ok(mut turns) = lane.unsettled.lock() {
                    turns.insert(effect, turn);
                }
                session.handle.fence();
                continue;
            };
            let mutation = OriginMutation {
                store: Arc::clone(&self.store),
                work: Arc::clone(&self.work),
                place: Arc::new(ChangePlace {
                    session: session.clone(),
                    effect: effect.clone().into(),
                    settled: AtomicBool::new(false),
                    turn: Some(turn),
                    _place: place,
                }),
                effect: effect.clone(),
                settled_before: None,
                peer: session.peer.clone(),
                handle: session.handle.clone(),
                phase: MutationPhase::Queued,
            };
            let session = session.clone();
            // If this session can't settle the change, or the coordinator stops,
            // the place leaves it to the next session.
            let _ = self.work.spawn(async move {
                let pending = &session.origin.pending;
                if let Ok(settlement) = mutation.reconcile_live(pending, Asked::<()>::JustNow).await
                {
                    session.origin.deliver_recovered(&effect, settlement);
                }
            });
        }
    }

    /// Take a slot and record one intent before any write. The slot is free
    /// for the next change when this returns.
    #[cfg(test)]
    pub(crate) async fn begin_mutation(
        &self,
        session: &OriginSession,
        module: String,
        name: String,
    ) -> Result<OriginMutation<S>, CoordinatorError> {
        let order = ChangeOrder::InTurn(String::new());
        let slot = self.mutation_slot(session, order).await?;
        OriginMutation::record(&self.store, &self.work, session, &slot, module, name).await
    }

    /// Wait until a change with this order may be sent on `session`.
    pub(crate) async fn mutation_slot(
        &self,
        session: &OriginSession,
        order: ChangeOrder,
    ) -> Result<MutationSlot, CoordinatorError> {
        if !session.effects {
            return Err(CoordinatorError::EffectsUnsupported);
        }
        self.check_session_owner(session)?;
        let lane = &session.lane;
        let slot = async {
            let (turn, ordinary) = match order {
                ChangeOrder::InTurn(name) => {
                    let turn = lane.turn(name)?.lock_owned().await;
                    let count = share(session.max_changes.saturating_sub(1));
                    (
                        Some(turn),
                        Some(PeerLane::take(&lane.ordinary, count).await?),
                    )
                }
                ChangeOrder::Now => (None, None),
            };
            let place = PeerLane::take(&lane.places, share(session.max_changes)).await?;
            let send = Arc::clone(&lane.send).lock_owned().await;
            Ok::<_, CoordinatorError>(MutationSlot {
                place: Arc::new(ChangePlace {
                    session: session.clone(),
                    effect: OnceLock::new(),
                    settled: AtomicBool::new(false),
                    turn: Some(ChangeTurn {
                        _turn: turn,
                        _ordinary: ordinary,
                    }),
                    _place: place,
                }),
                _send: Arc::new(send),
            })
        };
        let slot = tokio::select! {
            biased;
            () = self.work.stopping() => return Err(CoordinatorError::Stopped),
            slot = slot => Some(slot?),
            // A change ahead of this one can keep its turn for much longer than
            // this session lives.
            () = session.takes_no_more_changes() => None,
        };
        session.check_takes_changes()?;
        slot.ok_or(CoordinatorError::SessionReplaced)
    }

    /// Queue an origin frame that carries no mutation, independently of the
    /// mutation lane.
    #[cfg(test)]
    pub(crate) async fn send_pure(
        &self,
        session: &OriginSession,
        frame: OutboundFrame,
    ) -> Result<(), CoordinatorError> {
        self.check_session_owner(session)?;
        self.work
            .run_origin_task(send(session.handle.clone(), frame))
            .await?
    }

    /// Read the persisted watermark only if the destination's live epoch permits it.
    #[cfg(test)]
    pub(crate) async fn confirmed_watermark(
        &self,
        peer: PeerEpoch,
    ) -> Result<Option<EffectRef>, CoordinatorError> {
        self.store_call(move |store| {
            crate::read_epoch_watermark(store, &peer.fingerprint, &peer.ledger_epoch)
        })
        .await
    }

    /// Read the current origin confirmations for an outbound keepalive, off
    /// the reader task. This client publishes a contiguous prefix only, so
    /// `confirmed_effects` is absent even if the peer supports ranges.
    #[cfg(test)]
    pub(crate) async fn keepalive_confirmations(
        &self,
        session: &OriginSession,
    ) -> Result<(Option<EffectRef>, Option<Vec<ConfirmedRange>>), CoordinatorError> {
        self.check_session_owner(session)?;
        let watermark = if session.effects {
            self.confirmed_watermark(session.peer.clone()).await?
        } else {
            None
        };
        Ok((watermark, None))
    }

    pub(crate) fn check_session_owner(
        &self,
        session: &OriginSession,
    ) -> Result<(), CoordinatorError> {
        if Arc::ptr_eq(&self.work, &session.work) {
            Ok(())
        } else {
            Err(CoordinatorError::SessionReplaced)
        }
    }

    pub(crate) fn reserve_ordinary_leaf(
        &self,
        peer: PublicKey,
    ) -> Result<LeafReservation<OwnedRwLockReadGuard<()>>, CoordinatorError> {
        let lane = self.peer_lane(&peer.fingerprint())?;
        let guard = Arc::clone(&lane.leaf_connections)
            .try_read_owned()
            .map_err(|_| CoordinatorError::LeafConnectionBusy)?;
        Ok(LeafReservation {
            _guard: guard,
            _lane: lane,
        })
    }

    pub(crate) fn reserve_departure_leaf(
        &self,
        peer: PublicKey,
    ) -> Result<LeafReservation<OwnedRwLockWriteGuard<()>>, CoordinatorError> {
        let lane = self.peer_lane(&peer.fingerprint())?;
        let guard = Arc::clone(&lane.leaf_connections)
            .try_write_owned()
            .map_err(|_| CoordinatorError::LeafConnectionBusy)?;
        if lane
            .newest
            .lock()
            .map_err(|_| CoordinatorError::LaneUnavailable)?
            .upgrade()
            .is_some_and(|origin| !origin.is_closed())
        {
            return Err(CoordinatorError::LeafConnectionBusy);
        }
        Ok(LeafReservation {
            _guard: guard,
            _lane: lane,
        })
    }

    fn peer_lane(&self, peer: &str) -> Result<Arc<PeerLane>, CoordinatorError> {
        let lane = {
            let mut lanes = self
                .lanes
                .lock()
                .map_err(|_| CoordinatorError::LaneUnavailable)?;
            if let Some(lane) = lanes.get(peer) {
                Arc::clone(lane)
            } else {
                // Store work can outlive its session. It holds the lane, too, so
                // a peer never has two of them.
                lanes.retain(|_, lane| Arc::strong_count(lane) > 1 || lane.keeps_turns());
                let lane = Arc::new(PeerLane::default());
                lanes.insert(peer.to_owned(), Arc::clone(&lane));
                lane
            }
        };
        Ok(lane)
    }
}

impl<S> Drop for ClientCoordinator<S> {
    fn drop(&mut self) {
        self.work.stop();
    }
}

#[derive(PartialEq)]
enum MutationPhase {
    Unwritten,
    #[cfg(test)]
    NeverWritten,
    #[cfg(test)]
    MayHaveWritten,
    Queued,
}

/// One durably logged mutation and its place in the peer's lane. Dropping an
/// unsettled mutation leaves the row for recovery, which every later mutation
/// then waits for.
pub(crate) struct OriginMutation<S> {
    store: Arc<S>,
    work: Arc<Work>,
    place: Arc<ChangePlace>,
    effect: EffectRef,
    /// How far the changes before this one were settled when it was recorded.
    settled_before: Option<EffectRef>,
    peer: PeerEpoch,
    handle: SessionHandle,
    phase: MutationPhase,
}

impl<S: ClientStore> OriginMutation<S> {
    pub(crate) async fn record(
        store: &Arc<S>,
        work: &Arc<Work>,
        session: &OriginSession,
        slot: &MutationSlot,
        module: String,
        name: String,
    ) -> Result<Self, CoordinatorError> {
        let peer = session.peer.clone();
        let held = slot.clone();
        let intent_store = Arc::clone(store);
        let intent_peer = peer.clone();
        let (effect, settled_before) = work
            .blocking(move || {
                // Keep the whole slot until the row is saved.
                let held = held;
                // Read first, so that a failure here leaves no row behind. The
                // change can go without it.
                let settled_before = crate::read_epoch_watermark(
                    intent_store.as_ref(),
                    &intent_peer.fingerprint,
                    &intent_peer.ledger_epoch,
                )
                .unwrap_or_else(|error| {
                    log_unread_watermark(&error);
                    None
                });
                let effect = EffectRef {
                    incarnation: intent_store.local_identity()?.incarnation,
                    seq: intent_store.next_sequence()?,
                };
                // The store may report an error, or panic, after the commit.
                // A place is for one change, so this is still empty.
                let _ = held.place.effect.set(effect.clone());
                intent_store.record_intent(&intent_peer, &effect, &module, &name)?;
                Ok::<_, StoreError>((effect, settled_before))
            })
            .await??;
        Ok(Self {
            store: Arc::clone(store),
            work: Arc::clone(work),
            place: Arc::clone(&slot.place),
            effect,
            settled_before,
            peer,
            handle: session.handle.clone(),
            phase: MutationPhase::Unwritten,
        })
    }

    pub(crate) fn mark_queued(&mut self) {
        self.phase = MutationPhase::Queued;
    }

    /// The durable effect identifier to put in the call frame.
    pub(crate) fn effect(&self) -> &EffectRef {
        &self.effect
    }

    /// The settled prefix for the call frame, so that the computer can forget
    /// the changes before this one. An app that never pauses sends no keepalive,
    /// which would say the same.
    pub(crate) fn settled_before(&self) -> Option<&EffectRef> {
        self.settled_before.as_ref()
    }

    /// Queue the call once on the session used to log the intent. The supplied
    /// frame must encode this mutation's [`Self::effect`].
    #[cfg(test)]
    pub(crate) async fn send(&mut self, frame: OutboundFrame) -> Result<(), CoordinatorError> {
        if self.phase != MutationPhase::Unwritten {
            return Err(CoordinatorError::InvalidMutationState);
        }
        self.phase = MutationPhase::MayHaveWritten;
        let place = Arc::clone(&self.place);
        let handle = self.handle.clone();
        let write = self
            .work
            .run_origin_task(async move {
                let _place = place;
                send(handle, frame).await
            })
            .await?;
        self.phase = if write.is_ok() {
            MutationPhase::Queued
        } else {
            MutationPhase::NeverWritten
        };
        write
    }

    /// Settle by local never-written proof; this does not consult the peer epoch.
    pub(crate) async fn settle_never_written(self) -> Result<(), CoordinatorError> {
        match self.phase {
            MutationPhase::Unwritten => {}
            #[cfg(test)]
            MutationPhase::NeverWritten => {}
            _ => return Err(CoordinatorError::InvalidMutationState),
        }
        self.settle(move |store, effect| {
            store
                .settle_without_outcome(effect, UnrecordedSettlement::NotSent)
                .map(|transition| (transition, ()))
        })
        .await
    }

    /// Durably settle a terminal from the authenticated session for this effect
    /// and return it unchanged with its dispatch verdict after acknowledgment.
    pub(crate) async fn settle_live(
        self,
        terminal: Terminal,
        body_omitted: bool,
    ) -> Result<(Terminal, MutationVerdict), CoordinatorError> {
        if self.phase != MutationPhase::Queued {
            return Err(CoordinatorError::InvalidMutationState);
        }
        if body_omitted || !terminal.binary {
            if let Some((code, message)) =
                nonsettling_terminal(terminal.kind, &terminal.body, body_omitted)
            {
                return Err(CoordinatorError::NonSettling { code, message });
            }
        }
        // A binary body can resemble a JSON error without declaring a wire error code.
        let disposition = if terminal.binary && terminal.kind == CallFrameKind::Error {
            LedgeredTerminalDisposition::Ambiguous
        } else {
            ledgered_terminal_disposition(&self.effect, terminal.kind, &terminal.body)
        };
        self.settle(move |store, effect| {
            let (transition, verdict) = match disposition {
                LedgeredTerminalDisposition::Recorded => (
                    store.settle_recorded(effect, terminal.kind, &terminal.body, terminal.binary),
                    MutationVerdict::Ran,
                ),
                LedgeredTerminalDisposition::NotSent => (
                    store.settle_without_outcome(effect, UnrecordedSettlement::NotSent),
                    MutationVerdict::DidNotRun,
                ),
                LedgeredTerminalDisposition::Ambiguous => (
                    store.settle_without_outcome(effect, UnrecordedSettlement::Ambiguous),
                    MutationVerdict::Unknown,
                ),
            };
            Ok((transition?, (terminal, verdict)))
        })
        .await
    }

    /// Settle this mutation on its live session after a terminal that left the
    /// outcome uncertain (see [`crate::settles_on_live_session`]), with the
    /// `effect_status` request and settlement rules reconnect recovery uses
    /// ([`follow_live_effect`]). This mutation keeps its place meanwhile, which
    /// keeps the recovery of another session out. As long as the computer says
    /// that it is still working on the change, this asks again.
    ///
    /// The mutation is handed back when the live session cannot settle it; the
    /// caller then closes the session so reconnect recovery settles the row.
    pub(crate) async fn reconcile_live(
        self,
        pending: &PendingStatusQueries,
        asked: Asked<impl Send>,
    ) -> Result<RecoverySettlement, Box<Self>> {
        if self.phase != MutationPhase::Queued {
            return Err(Box::new(self));
        }
        let permit = RecoveryPermit::with_hold(
            Arc::clone(&self.place) as _,
            Arc::clone(&self.work),
            Arc::clone(&self.place.session.lane.pacer),
        );
        let mut follow_up = ChangeFollowUp {
            mutation: &self,
            pause: FIRST_PAUSE,
        };
        let result = match follow_live_effect(
            &self.store,
            &self.peer.fingerprint,
            &self.peer.ledger_epoch,
            &self.handle,
            pending,
            &Arc::new(()),
            &self.effect,
            &permit,
            asked,
            &mut follow_up,
        )
        .await
        {
            LiveReconcile::Settled(settlement) => {
                self.place.settled();
                publish_watermark(self.store, &self.work, self.peer, self.handle);
                return Ok(settlement);
            }
            LiveReconcile::LeftOut { kind } => {
                // The change is over, so its turn is, too. Its row stays for
                // a later session, and this one goes on.
                self.place.settled();
                return Ok(RecoverySettlement::LeftOut { kind });
            }
            LiveReconcile::Fallback(result) => result,
        };
        if !matches!(result, ReconcileResult::SessionClosed) {
            tracing::warn!(target: "fed_client", incarnation = %self.effect.incarnation,
                seq = self.effect.seq, ?result,
                "could not settle the mutation on the live session; closing it for reconnect recovery");
        }
        Err(Box::new(self))
    }

    /// Wait before the next question about a change that is still running.
    /// `false` leaves the change to the next session.
    async fn may_ask_again(&self, pause: Duration) -> bool {
        let session = &self.place.session;
        let mut gate = session.lane.gate.subscribe();
        tokio::select! {
            biased;
            () = self.work.stopping() => false,
            () = session.closed() => false,
            () = async { let _ = gate.wait_for(|gate| gate.installing > 0).await; } => false,
            () = async {
                sleep(pause).await;
                // A session that rotates sends nothing new. It ends soon.
                if session.is_rotating() {
                    std::future::pending::<()>().await;
                }
            } => true,
        }
    }

    async fn settle<T, F>(self, settle: F) -> Result<T, CoordinatorError>
    where
        F: FnOnce(&S, &EffectRef) -> Result<(SettlementTransition, T), StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let Self {
            store,
            work,
            place,
            effect,
            peer,
            handle,
            ..
        } = self;
        let settling = Arc::clone(&store);
        // The last holder of the place is this job or, if it never runs, this
        // future. If the row isn't settled by then, the place ends the session.
        let output = work
            .blocking(move || {
                let (transition, output) = settle(&settling, &effect)?;
                if transition == SettlementTransition::Conflict {
                    return Err(CoordinatorError::SettlementConflict);
                }
                place.settled();
                Ok(output)
            })
            .await??;
        publish_watermark(store, &work, peer, handle);
        Ok(output)
    }
}

/// The pauses between the questions about one change that is still running.
struct ChangeFollowUp<'a, S> {
    mutation: &'a OriginMutation<S>,
    pause: Duration,
}

impl<S: ClientStore> LiveFollowUp for ChangeFollowUp<'_, S> {
    /// An app leaves the row open even if its caller is gone. The change keeps
    /// its turn until its outcome is known.
    async fn keep_open(&self) -> bool {
        true
    }

    async fn may_ask_again(&mut self) -> bool {
        let pause = self.pause;
        self.pause = (pause * 2).min(LONGEST_PAUSE);
        self.mutation.may_ask_again(pause).await
    }
}

/// Tell the computer how far this device's changes are settled, so that it can
/// forget them. This holds no part of the lane and nobody waits for it. If two
/// settlements overtake each other here, the driver keeps the higher prefix.
fn publish_watermark<S: ClientStore>(
    store: Arc<S>,
    work: &Arc<Work>,
    peer: PeerEpoch,
    handle: SessionHandle,
) {
    let reading = Arc::clone(work);
    let _ = work.spawn(async move {
        let watermark = reading
            .blocking(move || {
                crate::read_epoch_watermark(store.as_ref(), &peer.fingerprint, &peer.ledger_epoch)
            })
            .await
            .and_then(|read| read.map_err(CoordinatorError::from));
        match watermark {
            Ok(Some(watermark)) => {
                let _ = timeout(QUEUE_TIMEOUT, handle.set_watermark(watermark)).await;
            }
            Ok(None) | Err(CoordinatorError::Stopped) => {}
            Err(error) => log_unread_watermark(&error),
        }
    });
}

fn log_unread_watermark(error: &dyn Error) {
    tracing::warn!(target: "fed_client", %error, "cannot read the settled watermark");
}

#[cfg(test)]
async fn send(handle: SessionHandle, frame: OutboundFrame) -> Result<(), CoordinatorError> {
    timeout(QUEUE_TIMEOUT, handle.send(frame))
        .await
        .map_err(|_| CoordinatorError::WriteTimedOut)?
        .map_err(CoordinatorError::Send)
}
