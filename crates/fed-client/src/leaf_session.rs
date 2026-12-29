//! Ordinary sessions on transports already authenticated by the caller.

use std::{fmt, sync::Arc, time::Duration};

use fed_core::{
    app_version::AppVersion,
    cpair::MachineId,
    frame::{ConfirmedRange, EffectRef, FedHeader},
    identity::PublicKey,
    profile::{
        DEFAULT_KEEPALIVE_MS, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT,
        MAX_LEDGER_DISPATCH_MAX_MS,
    },
    rdv::DRAIN_SETTLE_BUDGET_MS,
    session::{
        catalog_header, keepalive_header_with_confirmations, send_standalone_frame_bounded,
        CloseReason, HelloError, HelloParams, NegotiatedSession, OutboundFrame, SessionDriver,
        SessionEvent, SessionHandle, FEATURE_ECHO_V1, FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2,
        FEATURE_FRAMED_CALLS_V1, FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1, RECIPIENT_TOMBSTONED_BYE,
    },
    share::SessionKind,
    time::LastHeard,
    transport::{NoiseSession, TransportError},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    task::JoinHandle,
    time::{timeout, timeout_at, Instant},
};

use crate::{
    coordinator::{CatalogHistory, QUEUE_TIMEOUT},
    dial::{exchange_admitted_hello, AdmittedHelloError, DialError},
    link_check::Liveness,
    link_status::{log_contradicting_record, Observer},
    origin::Snapshot,
    pending_status_queries,
    proof::{make_session_proof, ProofChallenge},
    read_epoch_watermark,
    renewal::TerminalReason,
    route_status_reply,
    store::read_earlier_watermarks,
    work::Work,
    ClientCoordinator, ClientStore, CoordinatorError, OriginCallError, OriginSession,
    PendingStatusQueries,
};

/// Tell the computer what this device has settled, so that the computer can
/// forget it: `current` for this incarnation of the store, and `earlier` for
/// those before it. A failure means that the session is over, and the next one
/// says it again.
async fn confirm_settled(
    handle: &SessionHandle,
    negotiated: &NegotiatedSession,
    current: Option<EffectRef>,
    earlier: Vec<EffectRef>,
) {
    // All at once in one frame: an app may be open for a few seconds only.
    let ranges: Vec<_> = earlier
        .iter()
        .filter(|_| negotiated.peer_supports_effects_v2())
        .map(|settled| ConfirmedRange {
            incarnation: settled.incarnation.clone(),
            from: 0,
            to: settled.seq,
        })
        .collect();
    if current.is_some() || !ranges.is_empty() {
        let frame = OutboundFrame {
            header_json: keepalive_header_with_confirmations(current.as_ref(), &ranges),
            body: Vec::new(),
        };
        let _ = timeout(QUEUE_TIMEOUT, handle.send(frame)).await;
    }
    // And one by one on later keepalives. Only a watermark lets the computer
    // forget a change whose outcome it lost itself, in a crash.
    if !earlier.is_empty() {
        let _ = timeout(QUEUE_TIMEOUT, handle.set_prior_watermarks(earlier)).await;
    }
    if let Some(current) = current {
        let _ = timeout(QUEUE_TIMEOUT, handle.set_watermark(current)).await;
    }
}

/// Failure to establish an ordinary leaf session on an authenticated transport.
#[derive(Debug)]
pub enum LeafSessionError {
    /// The peer is unpinned or tombstoned.
    NotAdmitted,
    /// A direct transport or relay grant could not be obtained.
    Dial(DialError),
    /// A granted relay pipe or its Noise exchange failed.
    Relay(crate::RelayDialError),
    /// No configured carrier is eligible for this peer.
    NoCandidates,
    /// The authenticated hello was refused or could not be exchanged.
    Hello(HelloError),
    /// Store, driver, or recovery work could not complete.
    Coordinator(CoordinatorError),
    /// The peer's catalog could not be applied.
    Catalog(OriginCallError),
    /// A reply or peer session kind was incompatible with this session.
    Protocol,
    /// The transport closed or retired before installation completed.
    SessionClosed,
}

impl fmt::Display for LeafSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAdmitted => f.write_str("leaf peer not admitted"),
            Self::Dial(error) => write!(f, "leaf dial failed: {error}"),
            Self::Relay(error) => write!(f, "leaf relay failed: {error}"),
            Self::NoCandidates => f.write_str("no eligible leaf dial candidates"),
            Self::Hello(error) => write!(f, "leaf hello failed: {error}"),
            Self::Coordinator(error) => write!(f, "leaf session setup failed: {error}"),
            Self::Catalog(error) => write!(f, "leaf catalog rejected: {error}"),
            Self::Protocol => f.write_str("unexpected frame or session kind on leaf transport"),
            Self::SessionClosed => f.write_str("leaf session closed"),
        }
    }
}

impl std::error::Error for LeafSessionError {}

impl LeafSessionError {
    /// A service terminal requires sign-out, not a reconnect backoff.
    pub fn terminal_reason(&self) -> Option<TerminalReason> {
        match self {
            Self::Relay(crate::RelayDialError::Terminal(reason))
            | Self::Coordinator(CoordinatorError::Terminal(reason)) => Some(reason.clone()),
            Self::Hello(HelloError::Transport(TransportError::WsClosed { code: Some(code) })) => {
                TerminalReason::from_close_code(*code)
            }
            _ => None,
        }
    }
}

impl From<CoordinatorError> for LeafSessionError {
    fn from(error: CoordinatorError) -> Self {
        Self::Coordinator(error)
    }
}

/// What a leaf's hello says about this device.
#[derive(Clone)]
pub(crate) struct LeafHello {
    pub(crate) device_name: String,
    /// The largest body the computer may send.
    pub(crate) max_body_bytes: u64,
    pub(crate) app_version: Option<AppVersion>,
    pub(crate) departure: Option<Arc<crate::leave_computer::DepartureDial>>,
}

impl<S: ClientStore> ClientCoordinator<S> {
    /// Open an ordinary origin-only session over an authenticated Noise transport.
    /// The coordinator checks the peer's pin and tombstone before and after hello.
    /// The returned session has passed recovery, but calls still require an
    /// applied peer catalog. On loss or rotation, open a new transport; watches
    /// end rather than moving to the replacement.
    pub async fn open_leaf_session<T>(
        &self,
        stream: T,
        noise: NoiseSession,
        device_name: String,
    ) -> Result<OriginSession, LeafSessionError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let _reservation = self.reserve_ordinary_leaf(noise.peer_static())?;
        let hello = LeafHello {
            device_name,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            app_version: None,
            departure: None,
        };
        self.open_leaf_with_attempt(stream, noise, hello, None, None)
            .await
            .map(|(session, _)| session)
    }

    pub(crate) async fn leaf_peer_admitted(&self, peer: PublicKey) -> bool {
        self.leaf_peer_admission(peer).await.unwrap_or(false)
    }

    pub(crate) async fn leaf_peer_admission(
        &self,
        peer: PublicKey,
    ) -> Result<bool, CoordinatorError> {
        Self::leaf_admission(
            &self.work,
            Arc::clone(&self.store),
            Arc::clone(&self.catalog_history),
            peer,
        )
        .await
    }

    /// Keep a read failure alongside the transport's yes/no admission gate,
    /// so the gate stays closed without reporting that the pairing is gone.
    pub(crate) async fn check_leaf_admission(
        &self,
        peer: PublicKey,
        unreadable: &std::sync::Mutex<Option<CoordinatorError>>,
    ) -> bool {
        match self.leaf_peer_admission(peer).await {
            Ok(admitted) => admitted,
            Err(error) => {
                if let Ok(mut unreadable) = unreadable.lock() {
                    *unreadable = Some(error);
                }
                false
            }
        }
    }

    async fn leaf_admission(
        work: &Arc<Work>,
        store: Arc<S>,
        catalog_history: Arc<CatalogHistory>,
        peer: PublicKey,
    ) -> Result<bool, CoordinatorError> {
        work.blocking(move || {
            let admitted = store.is_pinned(peer)? && !store.is_tombstoned(peer)?;
            if !admitted {
                catalog_history.remove_peer(&peer.fingerprint());
            }
            Ok::<_, crate::StoreError>(admitted)
        })
        .await?
        .map_err(CoordinatorError::from)
    }

    pub(crate) async fn open_leaf_with_attempt<T>(
        &self,
        stream: T,
        noise: NoiseSession,
        hello: LeafHello,
        attempt_id: Option<String>,
        round: Observer<'_>,
    ) -> Result<(OriginSession, JoinHandle<LeafExit>), LeafSessionError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Hello and recovery carry the transport and session state across
        // awaits. Keep that state out of the dialer's inline select futures.
        self.work
            .run_ordered(async {
                tokio::select! {
                    biased;
                    () = self.work.stopping() => Err(CoordinatorError::Stopped.into()),
                    session = Box::pin(self.open_leaf(stream, noise, hello, attempt_id, round, |_| {})) => session,
                }
            })
            .await?
    }

    pub(crate) async fn open_leaf<T>(
        &self,
        mut stream: T,
        mut noise: NoiseSession,
        hello: LeafHello,
        attempt_id: Option<String>,
        round: Observer<'_>,
        on_driver: impl FnOnce(&SessionDriver<T>) + Send,
    ) -> Result<(OriginSession, JoinHandle<LeafExit>), LeafSessionError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let peer = noise.peer_static();
        let identity = self.store_call(ClientStore::local_identity).await?;
        let ours = HelloParams {
            max_body_bytes: hello.max_body_bytes,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_subscriptions: 0,
            keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
            incarnation: identity.incarnation,
            ledger_epoch: identity.ledger_epoch,
            device_name: hello.device_name,
            features: [
                FEATURE_MGMT_V1,
                FEATURE_EFFECTS_V1,
                FEATURE_EFFECTS_V2,
                FEATURE_SUBSCRIBE_V1,
                FEATURE_FRAMED_CALLS_V1,
                FEATURE_ECHO_V1,
            ]
            .map(str::to_owned)
            .to_vec(),
            connection_attempt_id: attempt_id,
            quantum_safe_link: true,
            app_version: hello.app_version,
        };
        let unreadable = std::sync::Mutex::new(None);
        let negotiated = exchange_admitted_hello(&mut stream, &mut noise, &ours, None, |_| {
            self.check_leaf_admission(peer, &unreadable)
        })
        .await
        .map_err(|error| match error {
            AdmittedHelloError::NotAdmitted => unreadable
                .into_inner()
                .ok()
                .flatten()
                .map_or(LeafSessionError::NotAdmitted, LeafSessionError::Coordinator),
            AdmittedHelloError::Hello(error) => LeafSessionError::Hello(error),
        })?;
        if negotiated.peer_session_kind != SessionKind::Ordinary {
            return Err(LeafSessionError::Protocol);
        }
        let fingerprint = peer.fingerprint();
        tracing::info!(target: "fed_client", peer_id = %fingerprint, is_quantum_safe = negotiated.quantum_safe,
            "the hello with a computer is done");
        let mut announced = MachineId::default();
        if matches!(&negotiated.peer_announcement.machine_id, Some(id) if hex::decode_to_slice(id, &mut announced).is_ok())
        {
            let bound = self.store_call(move |store| match store.peer_machine_id(peer)? {
                None => store
                    .keep_first_machine_id(peer, &announced)
                    .map(|()| announced),
                Some(bound) => Ok(bound),
            });
            match bound.await {
                Ok(bound) if bound != announced => {
                    tracing::warn!(target: "fed_client", peer_id = %fingerprint, "peer hello machine id differs from the bound one; keeping the bound id");
                }
                Err(error) => {
                    tracing::warn!(target: "fed_client", peer_id = %fingerprint, %error, "could not compare the machine id in the peer hello with the bound one, or keep it");
                }
                Ok(_) => {}
            }
        }
        let generation = self
            .store_call(ClientStore::next_catalog_generation)
            .await?;
        self.send_session_proof(&mut stream, &mut noise).await?;
        let initiator = noise.is_initiator();
        let (mut driver, handle, mut events) = SessionDriver::new_with_catalog_credit_pool(
            stream,
            noise,
            negotiated.clone(),
            ours,
            self.catalog_credits.clone(),
        );
        let last_heard = Arc::new(LastHeard::new(Arc::clone(&self.sleep_clock)));
        driver.observe_last_heard(Arc::clone(&last_heard));
        on_driver(&driver);
        let mut router = LeafRouter {
            handle: handle.clone(),
            negotiated: negotiated.clone(),
            pending: pending_status_queries(),
            early_catalog: None,
            installed: None,
        };
        let peer_handle = handle.clone();
        // A computer can announce its restart before this session is installed.
        let note_restart = || {
            if let Some(round) = round.filter(|_| peer_handle.peer_restarting()) {
                round.restarting();
            }
        };
        // Or it can end the pairing then. Its goodbye may still wait among the
        // events when something else notices the end of the session first.
        let note_peer_removal = |error: &LeafSessionError| {
            if let Some(round) = round {
                round.removed_by_computer(error);
            }
            if let Some(departure) = &hello.departure {
                departure.note_removal();
            }
        };
        let note_removal = |events: &mut mpsc::Receiver<SessionEvent>, error: &LeafSessionError| {
            while let Ok(event) = events.try_recv() {
                if ends_the_pairing(&event) {
                    note_peer_removal(error);
                }
            }
        };
        let scope = hello.departure.as_ref().map(|departure| &departure.work);
        self.start_driver_tracked_by(driver, scope)?;
        timeout(
            QUEUE_TIMEOUT,
            handle.send(OutboundFrame {
                header_json: catalog_header(generation),
                body: br#"{"modules":[]}"#.to_vec(),
            }),
        )
        .await
        .map_err(|_| CoordinatorError::WriteTimedOut)?
        .map_err(|error| {
            note_restart();
            let error = LeafSessionError::from(CoordinatorError::Send(error));
            note_removal(&mut events, &error);
            error
        })?;

        let install = self.install_session(
            fingerprint.clone(),
            &negotiated,
            handle,
            router.pending.clone(),
        );
        tokio::pin!(install);
        let result = loop {
            tokio::select! {
                biased;
                result = &mut install => break result,
                event = events.recv() => {
                    let removed = event.as_ref().is_some_and(ends_the_pairing);
                    if let Err(error) = router.route(event, &mut events).await {
                        note_restart();
                        if removed {
                            note_peer_removal(&error);
                        }
                        note_removal(&mut events, &error);
                        return Err(error);
                    }
                }
            }
        };
        if result.is_err() {
            note_restart();
        }
        if matches!(result, Err(CoordinatorError::FeatureDowngrade)) {
            // Installation queued a farewell. Fencing immediately could stop
            // the driver before it writes the refusal.
            let _ = timeout(QUEUE_TIMEOUT, async {
                while let Some(event) = events.recv().await {
                    if matches!(event, SessionEvent::Closed(_)) {
                        break;
                    }
                }
            })
            .await;
        }
        // Asked after recovery, which may just have found the contradiction,
        // and also if recovery failed afterwards.
        let epoch = negotiated.peer_ledger_epoch.clone();
        let asked = (fingerprint.clone(), epoch.clone());
        let poisoned = self
            .store_call(move |store| store.is_epoch_poisoned(&asked.0, &asked.1))
            .await;
        if matches!(poisoned, Ok(true)) {
            match round {
                Some(round) => round.record_contradicts(&epoch),
                None => log_contradicting_record(&fingerprint, &epoch),
            }
        }
        let mut session = result
            .map_err(LeafSessionError::from)
            .inspect_err(|error| note_removal(&mut events, error))?;
        session.leaf_peer = Some(peer);
        session.liveness = Some(Liveness {
            last_heard,
            stale_after: Duration::from_millis(negotiated.peer_keepalive_interval_ms) * 3,
        });
        if negotiated.peer_supports_effects() {
            let peer = session.peer_epoch().clone();
            // A watermark lets the destination prune its ledger. Wait until
            // the reconnect's recovery pass (which asks the peer about every
            // unsettled call and checks the peer's ledger still holds a known
            // recorded call) has finished, even if no rows settled.
            match self
                .store_call(move |store| {
                    let (peer, epoch) = (&peer.fingerprint, &peer.ledger_epoch);
                    Ok((
                        read_epoch_watermark(store, peer, epoch)?,
                        read_earlier_watermarks(store, peer, epoch)?,
                    ))
                })
                .await
            {
                Ok((current, earlier)) => {
                    confirm_settled(&session.handle, &negotiated, current, earlier).await;
                }
                Err(error) => {
                    tracing::error!(target: "fed_client", %error, "leaf session watermark load failed")
                }
            }
        }
        router.installed = Some(session.clone());
        if let Some(snapshot) = router.early_catalog.take() {
            session
                .publish_catalog(snapshot)
                .map_err(LeafSessionError::Catalog)?;
        }

        let work = Arc::clone(&self.work);
        let draining = session.clone();
        let routing = async move {
            let mut drain_deadline = None;
            loop {
                let mut route_error = None;
                tokio::select! {
                    biased;
                    () = work.stopping() => {
                        // The driver's owner (`start_driver`) ends the session
                        // on shutdown with `fed_shutdown`. Wait, bounded, for
                        // the driver to report Closed, whether or not this
                        // session still admits commands: the router fences
                        // the session when it is dropped, which would stop the
                        // driver before it writes that bye. Keep routing what
                        // the driver delivers meanwhile (replies, watch
                        // notices): it was read before the close, and its
                        // waiters are still listening.
                        let _ = timeout(QUEUE_TIMEOUT, router.route_until_closed(&mut events)).await;
                        return LeafExit::Closed;
                    }
                    drained = async { timeout_at(drain_deadline.unwrap(), draining.calls_drained()).await }, if drain_deadline.is_some() => {
                        if matches!(drained, Ok(Err(_))) {
                            return LeafExit::Closed;
                        }
                        break;
                    }
                    event = events.recv() => {
                        match event {
                            Some(SessionEvent::RekeyDue { triggered_at }) => {
                                if draining.start_rotation().is_err() {
                                    return LeafExit::Closed;
                                }
                                // The leaf does not have the peer's configured dispatch
                                // budget. Use the largest allowed budget to cap the
                                // drain without shortening individual call deadlines.
                                drain_deadline = Some(triggered_at + Duration::from_millis(
                                    MAX_LEDGER_DISPATCH_MAX_MS + DRAIN_SETTLE_BUDGET_MS,
                                ));
                            }
                            Some(SessionEvent::Closed(CloseReason::PeerBye { code }))
                                if code == "fed_rekey_needed" || code == "fed_rekey" => return LeafExit::Rotation,
                            Some(event) if ends_the_pairing(&event) => return LeafExit::RemovedByComputer,
                            Some(SessionEvent::Closed(CloseReason::TransportClosed { code: Some(code) }))
                                if TerminalReason::from_close_code(code).is_some() => {
                                    let _ = draining.terminal.set(TerminalReason::AccountDeleted);
                                    return LeafExit::AccountDeleted;
                                }
                            event => {
                                if let Err(error) = router.route(event, &mut events).await {
                                    route_error = Some(error);
                                }
                            }
                        }
                    }
                }
                if let Some(error) = route_error {
                    tracing::debug!(target: "fed_client", %error, "leaf session retired");
                    return LeafExit::Closed;
                }
            }
            let code = if initiator {
                "fed_rekey"
            } else {
                "fed_rekey_needed"
            };
            // If the computer has closed the session meanwhile, this goodbye
            // can't be queued any more, but the computer's own one still
            // waits to be read.
            let removed = timeout(QUEUE_TIMEOUT, async {
                let _ = router.handle.bye(code).await;
                router.route_until_closed(&mut events).await
            })
            .await
            .unwrap_or(false);
            if removed {
                LeafExit::RemovedByComputer
            } else {
                LeafExit::Rotation
            }
        };
        let work = Arc::clone(&self.work);
        let store = Arc::clone(&self.store);
        let history = Arc::clone(&self.catalog_history);
        let unanswered = Arc::clone(&session.origin.pending);
        let route_task = self.work.spawn_tracked_by(scope, async move {
            let ended = routing.await;
            // Every answer that arrived has been routed, and nothing new can be
            // asked on this session. End the waits for the other answers: the
            // next session can't ask about its changes before they are over.
            unanswered.lock().await.clear();
            let exit = match ended {
                // The account or the pairing is gone. A restart doesn't matter then.
                LeafExit::AccountDeleted | LeafExit::RemovedByComputer => ended,
                _ if peer_handle.peer_restarting() => LeafExit::Restarting,
                exit => exit,
            };
            // The host can withdraw a peer while this link is up. Recheck the
            // pin in a separate task so a store read cannot delay the redial.
            let cleanup_work = Arc::clone(&work);
            let _ = work.spawn(async move {
                let _ = Self::leaf_admission(&cleanup_work, store, history, peer).await;
            });
            exit
        })?;
        Ok((session, route_task))
    }

    /// Send the app's proof as the first frame after hello, where fed-wire
    /// §3.6.1 requires it. The driver starts only afterwards, because it could
    /// write a keepalive or an answer first. Only a broken connection is an
    /// error: the session goes on without a missing, failed or slow proof.
    async fn send_session_proof<T: AsyncWrite + Unpin>(
        &self,
        stream: &mut T,
        noise: &mut NoiseSession,
    ) -> Result<(), LeafSessionError> {
        let Some(hook) = &self.proof else {
            return Ok(());
        };
        let challenge = ProofChallenge::session(&noise.handshake_hash());
        let Some(frame) = make_session_proof(hook, noise.peer_static(), challenge).await else {
            return Ok(());
        };
        send_standalone_frame_bounded(stream, noise, &frame, Instant::now() + QUEUE_TIMEOUT)
            .await
            .map_err(|_| LeafSessionError::SessionClosed)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeafExit {
    Closed,
    Rotation,
    AccountDeleted,
    /// The computer said goodbye because it restarts.
    Restarting,
    /// The computer said goodbye because it doesn't accept this device any more.
    RemovedByComputer,
}

/// Whether this is the computer's goodbye to a device that it has unpaired, or
/// that the account has removed (fed-wire §9).
fn ends_the_pairing(event: &SessionEvent) -> bool {
    matches!(event, SessionEvent::Closed(CloseReason::PeerBye { code })
        if code == RECIPIENT_TOMBSTONED_BYE)
}

struct LeafRouter {
    handle: SessionHandle,
    negotiated: NegotiatedSession,
    pending: PendingStatusQueries,
    early_catalog: Option<Snapshot>,
    installed: Option<OriginSession>,
}

impl LeafRouter {
    /// Deliver received frames before turning the driver's close into session
    /// loss. Says whether the computer closed because it ended the pairing.
    async fn route_until_closed(&mut self, events: &mut mpsc::Receiver<SessionEvent>) -> bool {
        while let Some(event) = events.recv().await {
            if matches!(event, SessionEvent::Closed(_)) {
                return ends_the_pairing(&event);
            }
            let _ = self.route(Some(event), events).await;
        }
        false
    }

    async fn route(
        &mut self,
        event: Option<SessionEvent>,
        events: &mut mpsc::Receiver<SessionEvent>,
    ) -> Result<(), LeafSessionError> {
        let (frame, _credit) = match event {
            Some(SessionEvent::Frame(frame)) => (frame, None),
            Some(SessionEvent::CatalogFrame { frame, credit }) => {
                let credit = if let Some(reacquirer) = credit.reacquirer_if_released() {
                    reacquirer.acquire(frame.body.len()).await
                } else {
                    credit
                };
                (frame, Some(credit))
            }
            Some(SessionEvent::Closed(CloseReason::TransportClosed { code: Some(code) }))
                if TerminalReason::from_close_code(code).is_some() =>
            {
                return Err(CoordinatorError::Terminal(TerminalReason::AccountDeleted).into());
            }
            Some(SessionEvent::Closed(_) | SessionEvent::RekeyDue { .. }) | None => {
                return Err(LeafSessionError::SessionClosed);
            }
            Some(SessionEvent::ShareFrame { .. }) => return Err(LeafSessionError::Protocol),
            Some(
                SessionEvent::Keepalive { .. }
                | SessionEvent::SessionAssertion { .. }
                | SessionEvent::AndroidSessionSignature { .. },
            ) => return Ok(()),
        };
        let Some(frame) = route_status_reply(frame, &self.negotiated, &self.pending)
            .await
            .map_err(|_| LeafSessionError::Protocol)?
        else {
            return Ok(());
        };
        match frame.header {
            FedHeader::Catalog { generation } => {
                let snapshot = match Snapshot::translate(generation, &frame.body, &self.negotiated)
                {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        self.reject_protocol(error.to_string(), events).await;
                        return Err(LeafSessionError::Catalog(OriginCallError::InvalidCatalog(
                            error,
                        )));
                    }
                };
                if let Some(session) = &self.installed {
                    session
                        .publish_catalog(snapshot)
                        .map_err(LeafSessionError::Catalog)?;
                } else if self
                    .early_catalog
                    .as_ref()
                    .is_none_or(|last| generation > last.generation)
                {
                    // Retain one validated snapshot per recovering session, not
                    // the raw body or its byte reservation. Holding that
                    // reservation could block a later catalog in front of a
                    // status reply on the same connection.
                    self.early_catalog = Some(snapshot);
                }
            }
            FedHeader::CallFrame { .. } => {
                if let Some(session) = &self.installed {
                    session.route_call_reply(frame);
                }
            }
            FedHeader::Open { id }
            | FedHeader::SubscriptionRefused { id, .. }
            | FedHeader::Notice { id }
            | FedHeader::End { id, .. } => {
                let kind = match &frame.header {
                    FedHeader::Open { .. } => "open",
                    FedHeader::SubscriptionRefused { .. } => "subscription_refused",
                    FedHeader::Notice { .. } => "notice",
                    _ => "end",
                };
                if !self
                    .installed
                    .as_ref()
                    .is_some_and(|session| session.route_watch_reply(frame))
                {
                    self.reject_protocol(
                        format!("unexpected subscription {kind} for id {id}"),
                        events,
                    )
                    .await;
                    return Err(LeafSessionError::Protocol);
                }
            }
            // This device advertises no exported operations and dispatches nothing.
            _ => {}
        }
        Ok(())
    }

    async fn reject_protocol(&self, what: String, events: &mut mpsc::Receiver<SessionEvent>) {
        tracing::warn!(target: "fed_client", detail = %what, "leaf peer violated the session protocol");
        let _ = timeout(QUEUE_TIMEOUT, async {
            if self.handle.protocol_violation(what).await.is_ok() {
                while let Some(event) = events.recv().await {
                    if matches!(event, SessionEvent::Closed(_)) {
                        break;
                    }
                }
            }
        })
        .await;
    }
}

impl Drop for LeafRouter {
    fn drop(&mut self) {
        if let Some(session) = &self.installed {
            session.close();
        } else {
            self.handle.fence();
        }
    }
}
