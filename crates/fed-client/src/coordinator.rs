//! Ownership of the client's in-flight origin work and per-peer mutation lane.

use std::{
    collections::HashMap,
    error::Error,
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, Weak,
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
    sync::{watch, Mutex as AsyncMutex, OwnedMutexGuard},
    task::{JoinError, JoinHandle},
    time::timeout,
};

use crate::{
    dial::{DirectConnector, TcpConnector},
    ledgered_terminal_disposition,
    link_check::Liveness,
    nonsettling_terminal,
    origin::{OriginWire, RecoveryReplies, SessionWaiters},
    recovery::{
        reconcile_peer, PendingStatusQueries, ReconcileResult, RecoveryContext, RecoveryPermit,
        RecoverySettlement,
    },
    work::Work,
    ClientStore, LedgeredTerminalDisposition, MutationVerdict, PeerEpoch, SettlementTransition,
    StoreError, Terminal, UnrecordedSettlement, WatchSession,
};

pub(crate) const QUEUE_TIMEOUT: Duration = Duration::from_secs(10);
const CATALOG_BODY_BUDGET: usize = 8 * 1024 * 1024;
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
    /// The destination's epoch contradicted a durable recorded outcome.
    PoisonedEpoch,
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
            Self::PoisonedEpoch => f.write_str("peer ledger epoch is poisoned"),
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
    pub(crate) sleep_clock: Arc<dyn SleepClock>,
    pub(crate) proof: Option<Arc<dyn crate::proof::AppProof>>,
}

#[derive(Default)]
struct PeerLane {
    mutex: Arc<AsyncMutex<()>>,
    generation: AtomicU64,
    replies: Arc<RecoveryReplies>,
    /// The clock of the newest session that asks for the outcomes of earlier
    /// changes. A change that waits for its outcome follows it.
    receiving: watch::Sender<Option<ReceiveClock>>,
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

    /// Read the machine name bound to the peer's pin at pairing. This does
    /// not require a live session, and returns no id from a hello.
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
        let work = Arc::clone(&self.work);
        let goodbye = driver.bye_trigger();
        self.work.spawn(async move {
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
    /// Its reader must route status results during recovery. Pure traffic on an
    /// incumbent session does not acquire the peer's mutation lane.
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
        let guard = self.peer_guard(&lane).await?;
        lane.receiving
            .send_replace(Some(handle.receive_clock().clone()));
        let generation = lane
            .generation
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or(CoordinatorError::LaneUnavailable)?;
        let supported = negotiated.peer_supports_effects();
        let permit = RecoveryPermit::with_guard(guard, Arc::clone(&self.work));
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
        let peer = PeerEpoch {
            fingerprint: peer,
            incarnation: negotiated.peer_incarnation.clone(),
            ledger_epoch: negotiated.peer_ledger_epoch.clone(),
        };
        if supported {
            let context = RecoveryContext {
                owner: Some(SessionWaiters::new(
                    peer.fingerprint.clone(),
                    Arc::clone(&lane.replies),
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
            if result != ReconcileResult::Complete {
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
        let origin = OriginWire::new(
            negotiated.clone(),
            catalog_lease,
            Arc::clone(&lane.replies),
            pending,
        );
        let watches = WatchSession::with_work(handle.clone(), negotiated, Arc::clone(&self.work));
        // The recovery permit still holds the lane. A failed attempt must not
        // publish a generation or fence the incumbent's mutation admission.
        lane.generation.store(generation, Ordering::Release);
        Ok(OriginSession {
            handle,
            leaf_peer: None,
            liveness: None,
            peer,
            effects: supported,
            generation,
            lane,
            work: Arc::clone(&self.work),
            origin: Arc::new(origin),
            watches,
            terminal: Arc::default(),
        })
    }

    /// Acquire the peer's mutation lane and record one intent before any write.
    /// An unresolved older intent requires recovery, never replay.
    #[cfg(test)]
    pub(crate) async fn begin_mutation(
        &self,
        session: &OriginSession,
        module: String,
        name: String,
    ) -> Result<OriginMutation<S>, CoordinatorError> {
        let guard = self.mutation_slot(session).await?;
        OriginMutation::record(&self.store, &self.work, session, guard, module, name).await
    }

    pub(crate) async fn mutation_slot(
        &self,
        session: &OriginSession,
    ) -> Result<Arc<OwnedMutexGuard<()>>, CoordinatorError> {
        if !session.effects {
            return Err(CoordinatorError::EffectsUnsupported);
        }
        self.check_session_owner(session)?;
        let guard = Arc::new(self.peer_guard(&session.lane).await?);
        if session.generation != session.lane.generation.load(Ordering::Acquire) {
            return Err(CoordinatorError::SessionReplaced);
        }
        if session.handle.is_closed() {
            return Err(CoordinatorError::Recovery(ReconcileResult::SessionClosed));
        }
        Ok(guard)
    }

    /// Queue an origin frame that carries no mutation, independently of the
    /// mutation lane. An incumbent can carry pure calls while its successor is
    /// asking about old writes, until the incumbent's transport is closed.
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

    fn peer_lane(&self, peer: &str) -> Result<Arc<PeerLane>, CoordinatorError> {
        let lane = {
            let mut lanes = self
                .lanes
                .lock()
                .map_err(|_| CoordinatorError::LaneUnavailable)?;
            if let Some(lane) = lanes.get(peer) {
                Arc::clone(lane)
            } else {
                // Detached store work can still own the mutex after its session
                // future drops, so keep that lane until both references are idle.
                lanes.retain(|_, lane| {
                    Arc::strong_count(lane) > 1 || Arc::strong_count(&lane.mutex) > 1
                });
                let lane = Arc::new(PeerLane::default());
                lanes.insert(peer.to_owned(), Arc::clone(&lane));
                lane
            }
        };
        Ok(lane)
    }

    async fn peer_guard(&self, lane: &PeerLane) -> Result<OwnedMutexGuard<()>, CoordinatorError> {
        tokio::select! {
            biased;
            () = self.work.stopping() => Err(CoordinatorError::Stopped),
            guard = Arc::clone(&lane.mutex).lock_owned() => Ok(guard),
        }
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

/// One durably logged mutation and its exclusive slot in the peer's lane.
/// Dropping an unsettled mutation leaves the row for recovery; a new mutation
/// cannot overtake it even on a different session.
pub(crate) struct OriginMutation<S> {
    store: Arc<S>,
    work: Arc<Work>,
    guard: Arc<OwnedMutexGuard<()>>,
    effect: EffectRef,
    peer: PeerEpoch,
    handle: SessionHandle,
    phase: MutationPhase,
}

impl<S: ClientStore> OriginMutation<S> {
    pub(crate) async fn record(
        store: &Arc<S>,
        work: &Arc<Work>,
        session: &OriginSession,
        guard: Arc<OwnedMutexGuard<()>>,
        module: String,
        name: String,
    ) -> Result<Self, CoordinatorError> {
        let peer = session.peer.clone();
        let held = Arc::clone(&guard);
        let intent_store = Arc::clone(store);
        let intent_peer = peer.clone();
        let effect = work
            .blocking(move || {
                let _held = held;
                if intent_store.has_unsettled(&intent_peer.fingerprint)? {
                    return Err(CoordinatorError::RecoveryRequired);
                }
                if intent_store
                    .is_epoch_poisoned(&intent_peer.fingerprint, &intent_peer.ledger_epoch)?
                {
                    return Err(CoordinatorError::PoisonedEpoch);
                }
                let effect = EffectRef {
                    incarnation: intent_store.local_identity()?.incarnation,
                    seq: intent_store.next_sequence()?,
                };
                intent_store.record_intent(&intent_peer, &effect, &module, &name)?;
                Ok(effect)
            })
            .await??;
        Ok(Self {
            store: Arc::clone(store),
            work: Arc::clone(work),
            guard,
            effect,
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

    /// Queue the call once on the session used to log the intent. The supplied
    /// frame must encode this mutation's [`Self::effect`].
    #[cfg(test)]
    pub(crate) async fn send(&mut self, frame: OutboundFrame) -> Result<(), CoordinatorError> {
        if self.phase != MutationPhase::Unwritten {
            return Err(CoordinatorError::InvalidMutationState);
        }
        self.phase = MutationPhase::MayHaveWritten;
        let guard = Arc::clone(&self.guard);
        let handle = self.handle.clone();
        let write = self
            .work
            .run_origin_task(async move {
                let _guard = guard;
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
    /// ([`crate::reconcile_live_effect`]). It runs under this
    /// mutation's slot in the peer's lane, which is also the peer's recovery
    /// lock, so no later mutation goes out before this one settles. The
    /// mutation is handed back when the live session cannot settle it; the
    /// caller then closes the session so reconnect recovery settles the row.
    pub(crate) async fn reconcile_live(
        self,
        pending: &PendingStatusQueries,
    ) -> Result<RecoverySettlement, Box<Self>> {
        if self.phase != MutationPhase::Queued {
            return Err(Box::new(self));
        }
        let permit =
            RecoveryPermit::with_shared_guard(Arc::clone(&self.guard), Arc::clone(&self.work));
        match crate::recovery::reconcile_live_effect(
            Arc::clone(&self.store),
            self.peer.fingerprint.clone(),
            self.peer.ledger_epoch.clone(),
            &self.handle,
            pending,
            Arc::new(()),
            self.effect.clone(),
            &permit,
        )
        .await
        {
            crate::recovery::LiveReconcile::Settled(settlement) => Ok(settlement),
            crate::recovery::LiveReconcile::Fallback(result) => {
                tracing::warn!(target: "fed_client", incarnation = %self.effect.incarnation,
                    seq = self.effect.seq, ?result,
                    "could not settle the mutation on the live session; closing it for reconnect recovery");
                Err(Box::new(self))
            }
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
            guard,
            effect,
            peer,
            handle,
            ..
        } = self;
        let settlement_guard = Arc::clone(&guard);
        let (transition, output, watermark) = work
            .blocking(move || {
                let _guard = settlement_guard;
                let (transition, output) = settle(&store, &effect)?;
                let watermark = if transition == SettlementTransition::Conflict {
                    None
                } else {
                    crate::read_epoch_watermark(store.as_ref(), &peer.fingerprint, &peer.ledger_epoch)
                        .inspect_err(|error| tracing::warn!(target: "fed_client", %error, "cannot read the settled watermark"))
                        .ok()
                        .flatten()
                };
                Ok::<_, StoreError>((transition, output, watermark))
            })
            .await
            .and_then(|result| result.map_err(CoordinatorError::from))
            .inspect_err(|_| {
                if !work.is_stopped() {
                    handle.fence();
                }
            })?;
        if transition == SettlementTransition::Conflict {
            if !work.is_stopped() {
                handle.fence();
            }
            return Err(CoordinatorError::SettlementConflict);
        }
        if let Some(watermark) = watermark {
            // Keep publication ordered with recovery and later settlements,
            // without making the caller wait for the command queue.
            let _ = work.spawn(async move {
                let _guard = guard;
                let _ = timeout(QUEUE_TIMEOUT, handle.set_watermark(watermark)).await;
            });
        }
        Ok(output)
    }
}

#[cfg(test)]
async fn send(handle: SessionHandle, frame: OutboundFrame) -> Result<(), CoordinatorError> {
    timeout(QUEUE_TIMEOUT, handle.send(frame))
        .await
        .map_err(|_| CoordinatorError::WriteTimedOut)?
        .map_err(CoordinatorError::Send)
}
