//! Dial-only transport acquisition, relay routing, and reconnect lifetime.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use fed_core::{
    app_version::AppVersion,
    identity::{CloudSigner, IdentityProvider, PublicKey},
    pairing::remote_pairing_trial,
    profile::{DEFAULT_MAX_BODY_BYTES, MIN_MAX_BODY_BYTES},
    rdv::{lower_pubkey_initiates, DirectAddresses, PipeSide},
    remote_pair::{Mode, Purpose},
    session::{HelloError, RECIPIENT_TOMBSTONED_BYE},
    transport::{read_handshake_record, NoiseSession, HANDSHAKE_TIMEOUT},
};
use tokio::{sync::watch, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{
    control::{RelayControlHandle, RelayGrantTicket},
    dial::{
        connect_leaf_candidate, next_dial_delay, request_leaf_relay_grant, DialError, DirectStream,
        DIAL_BACKOFF_CAP, DIAL_BACKOFF_INITIAL,
    },
    leaf_session::{LeafExit, LeafHello},
    leave_computer::DepartureDial,
    link_check::session_works,
    link_status::{
        direct_failure, observed, opening_failure, relay_failure, routed_failure, AwayReason,
        Failure, LinkPhase, LinkReport, LinkState, LinkStatus, Observer, Round,
    },
    map_relay_noise_error,
    race::{race, Step},
    relay_pipe::{initiate_relay_noise, open_relay_pipe},
    renewal::TerminalReason,
    routed::connect_routed,
    AppliedCatalog, ClientCoordinator, ClientStore, CoordinatorError, LeafSessionError, LinkCheck,
    OriginSession, RelayCarrier, RelayDialError,
};

/// The wait between two rounds while the computer restarts. It is back after a
/// few seconds, so a growing wait would only make the interruption longer.
const RESTART_DIAL_WAIT: Duration = Duration::from_secs(2);

/// An authenticated path to the computer, before hello.
enum LeafCarrier {
    Direct(DirectStream, NoiseSession),
    // Much larger than the direct one, which is boxed already.
    Relay(Box<RelayCarrier>, NoiseSession),
}

/// The identity and eligible carriers for one ordinary dial-only peer.
#[derive(Clone)]
pub struct LeafDialConfig {
    /// Nonblocking Noise and proof-of-possession identity used by the engine.
    pub identity: Arc<dyn IdentityProvider>,
    /// Local device display name sent in hello.
    pub device_name: String,
    /// The version of your app, which the computer shows a person beside this
    /// device. Set it to what your users see, such as `1.1` with build `553`.
    /// Without it, the computer keeps showing the last one it was told. It is
    /// only for display: the computer decides nothing by it.
    pub app_version: Option<AppVersion>,
    /// The pinned public key expected in the Noise handshake.
    pub peer: PublicKey,
    /// Direct TCP addresses, in preference order.
    /// [`direct_addresses`](fed_core::rdv::direct_addresses) makes them from
    /// the account's device list and this device's own networks. A list of
    /// texts such as `192.0.2.1:9444` converts with `.into()`.
    pub direct: DirectAddresses,
    /// Control handle and signer when the peer has a relay candidate. The leaf
    /// can use it only when its key sorts lower than the peer's.
    pub relay: Option<(RelayControlHandle, Arc<dyn CloudSigner>)>,
    /// The largest reply body this device takes, from 4,096 bytes to 16 MiB;
    /// a value outside that range counts as the nearest bound. The computer
    /// refuses a call whose reply is larger with `fed_body_too_large`. Lower
    /// it on a device with little memory.
    ///
    /// Better choose it once than lower it later, for example in an update of
    /// the app. If the answer to a change got lost with its connection and is
    /// longer than the new limit, the computer can't hand it over any more. The
    /// change ran, but its outcome stays unknown until the limit is raised
    /// again ([`UnknownCause::AnswerLeftOut`](crate::UnknownCause::AnswerLeftOut)).
    /// Until then the computer also keeps all later changes made under the same
    /// incarnation of the store, and it refuses new ones when its record is
    /// full.
    pub max_body_bytes: u64,
}

impl LeafDialConfig {
    /// A configuration without any address, relay or app version, with the
    /// default body limit of 16 MiB.
    pub fn new(identity: Arc<dyn IdentityProvider>, device_name: String, peer: PublicKey) -> Self {
        Self {
            identity,
            device_name,
            app_version: None,
            peer,
            direct: DirectAddresses::default(),
            relay: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    /// The relay, if this device may open it: only the lower key does.
    fn usable_relay(&self) -> Option<&(RelayControlHandle, Arc<dyn CloudSigner>)> {
        self.relay
            .as_ref()
            .filter(|_| lower_pubkey_initiates(self.identity.public_key(), self.peer))
    }
}

/// A reconnecting ordinary leaf link. Clones observe the same current session.
/// Use one reconnecting link per peer on a coordinator. Dropping the last link
/// handle stops that link without blocking, and says goodbye to the computer in
/// the background; [`Self::close`] waits for that. Before another coordinator
/// opens the same store, stop this one with [`Self::shutdown`], so that the two
/// never write to it at the same time.
pub struct ReconnectingSession<S> {
    engine: Arc<ClientCoordinator<S>>,
    current: watch::Receiver<LinkState>,
    link: Arc<LinkControl>,
}

/// What the handles of one link tell its reconnect loop.
struct LinkControl {
    direct: watch::Sender<DirectAddresses>,
    /// Counts requests to dial without waiting for the backoff.
    dial_now: watch::Sender<u64>,
    stop: CancellationToken,
    /// The check in progress, or the last one.
    check: Mutex<Option<watch::Receiver<Option<LinkCheck>>>>,
}

impl LinkControl {
    fn dial_now(&self) {
        self.dial_now.send_modify(|count| *count += 1);
    }
}

impl<S> Clone for ReconnectingSession<S> {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            current: self.current.clone(),
            link: Arc::clone(&self.link),
        }
    }
}

impl<S: ClientStore> ReconnectingSession<S> {
    /// Copy the applied catalog of the current session without waiting to connect.
    /// Returns `None` while no session is accepting calls or before it applies
    /// its first catalog. To wait for changes, select a session with
    /// [`Self::session`] and use [`OriginSession::wait_for_catalog_change`].
    pub fn applied_catalog(&self) -> Option<AppliedCatalog> {
        let session = match &self.current.borrow().phase {
            LinkPhase::Connected(session) => session.as_ref().clone(),
            LinkPhase::Disconnected | LinkPhase::Terminal(_) => return None,
        };
        if !session.accepting_calls() {
            return None;
        }
        session.applied_catalog()
    }

    /// Wait for an installed session, including across a disconnected interval.
    /// Work awaiting a session has not been sent or recorded. Once a session is
    /// returned, send on that session only: never retry a written mutation here.
    /// Catalog readiness is checked by the origin API on the selected session.
    pub async fn session(&self) -> Result<OriginSession, CoordinatorError> {
        let mut current = self.current.clone();
        let session = tokio::select! {
            biased;
            () = self.engine.work.stopping() => return Err(CoordinatorError::Stopped),
            session = current.wait_for(|state| match &state.phase {
                LinkPhase::Connected(session) => session.accepting_calls(),
                LinkPhase::Terminal(_) => true,
                LinkPhase::Disconnected => false,
            }) => session.map_err(|_| CoordinatorError::Stopped)?,
        };
        match &session.phase {
            LinkPhase::Connected(session) => Ok(session.as_ref().clone()),
            LinkPhase::Terminal(reason) => Err(CoordinatorError::Terminal(reason.clone())),
            LinkPhase::Disconnected => Err(CoordinatorError::Stopped),
        }
    }

    /// What the link is doing now, or why the computer isn't there.
    ///
    /// Use this to show a person the state of the connection. To send
    /// something, wait for [`Self::session`] instead: a status can be out of
    /// date a moment later.
    pub fn status(&self) -> LinkStatus {
        if self.engine.work.is_stopped() {
            return LinkStatus::Stopped;
        }
        // Asked before the state is read: the task writes how the link ended and then goes, and
        // the other way round its last word could be missed in between.
        let task_gone = self.current.has_changed().is_err();
        let status = self.current.borrow().status();
        // Only a link that has ended for good stops reporting. Otherwise nobody dials any more.
        if task_gone && !matches!(status, LinkStatus::Ended(_)) {
            return LinkStatus::Stopped;
        }
        status
    }

    /// Wait until the status differs from `seen`, and return the new one. This
    /// returns at once if it already differs.
    ///
    /// Pass the status that your app shows, and no change is lost, however long
    /// your app was busy in between. If the status changed several times
    /// meanwhile, you get only the last one. You can drop the returned future
    /// at any time and call this again.
    ///
    /// After [`LinkStatus::Stopped`] nothing changes any more, so waiting for
    /// something else than that never ends.
    pub async fn wait_for_status_change(&self, seen: &LinkStatus) -> LinkStatus {
        let mut current = self.current.clone();
        loop {
            // Marked as seen before it is read, so that a change in between
            // ends the wait below.
            current.mark_unchanged();
            let status = self.status();
            if status != *seen {
                return status;
            }
            if status == LinkStatus::Stopped {
                return std::future::pending().await;
            }
            tokio::select! {
                biased;
                () = self.engine.work.stopping() => {}
                changed = current.changed() => {
                    // A link that has ended for good can still be stopped.
                    if changed.is_err() && self.status() == *seen {
                        self.engine.work.stopping().await;
                    }
                }
            }
        }
    }

    /// Replace direct addresses for subsequent attempts, waking a link in backoff.
    /// An installed session and an attempt already in progress are not interrupted.
    ///
    /// A value equal to the last one does nothing, so an app can call this
    /// whenever it has made one. To connect without a wait, use
    /// [`Self::check_now`].
    pub fn update_direct_candidates(&self, addresses: DirectAddresses) {
        self.link.direct.send_if_modified(|current| {
            let differs = *current != addresses;
            if differs {
                *current = addresses;
            }
            differs
        });
    }

    /// Find out now whether the connection to the computer still works, and
    /// replace it at once if it doesn't.
    ///
    /// Call this when your app comes to the front and when the device's
    /// network changes. A phone can sleep for hours, or move from Wi-Fi to
    /// mobile data, without its old connection noticing. If the direct
    /// addresses changed too, call [`Self::update_direct_candidates`] first.
    ///
    /// - Without a connection, a waiting link dials immediately.
    /// - A connection that has been silent for too long, or whose computer is
    ///   too old to be asked, is replaced without asking.
    /// - Otherwise the computer is asked. If it answers, the session and the
    ///   calls running on it stay as they are. The answer usually takes one
    ///   network round trip, and the check gives up after 1.5 seconds.
    /// - The computer can't answer in the middle of a large reply. While one
    ///   arrives, the check gives up only if nothing more of it comes for 5
    ///   seconds. If it is still arriving after 10 seconds, the connection
    ///   works, and the session stays. Your own upload is no such proof.
    ///
    /// Replacing a connection loses no change: one whose outcome isn't known
    /// yet is settled with the computer after the reconnect and never sent
    /// twice. Wait for the new session with [`Self::session`].
    ///
    /// You can call this as often as you like, from several places at once.
    /// Calls during a running check join it and get the same result. You may
    /// also drop the returned future at any time; a check that has begun
    /// finishes on its own.
    pub async fn check_now(&self) -> LinkCheck {
        // Without its task, nobody would dial.
        if self.engine.work.is_stopped() || self.current.has_changed().is_err() {
            return LinkCheck::Ended;
        }
        let session = match &self.current.borrow().phase {
            LinkPhase::Connected(session) => Some(session.as_ref().clone()),
            LinkPhase::Disconnected => None,
            LinkPhase::Terminal(_) => return LinkCheck::Ended,
        };
        let Some(session) = session else {
            self.link.dial_now();
            return LinkCheck::Dialing;
        };
        let Some(mut result) = self.join_check(session) else {
            return LinkCheck::Ended;
        };
        let result = result.wait_for(Option::is_some).await;
        result.map_or(LinkCheck::Ended, |result| {
            result.unwrap_or(LinkCheck::Ended)
        })
    }

    /// The running check, or a new one of `session`. `None` once the
    /// coordinator has stopped, or if starting an earlier check panicked.
    fn join_check(&self, session: OriginSession) -> Option<watch::Receiver<Option<LinkCheck>>> {
        let mut check = self.link.check.lock().ok()?;
        if let Some(running) = &*check {
            // The sender lives exactly as long as the check's task.
            if running.borrow().is_none() && running.has_changed().is_ok() {
                return Some(running.clone());
            }
        }
        let (report, result) = watch::channel(None);
        let engine = Arc::clone(&self.engine);
        let link = Arc::clone(&self.link);
        self.engine
            .work
            .spawn(async move {
                let works = tokio::select! {
                    biased;
                    () = engine.work.stopping() => {
                        report.send_replace(Some(LinkCheck::Ended));
                        return;
                    }
                    works = session_works(&session) => works,
                };
                let outcome = if works {
                    LinkCheck::Kept
                } else {
                    // Ask for the dial first: closing the session wakes the
                    // reconnect loop, which must not begin a backoff.
                    link.dial_now();
                    session.handle.close_stale();
                    LinkCheck::Dialing
                };
                report.send_replace(Some(outcome));
            })
            .ok()?;
        *check = Some(result.clone());
        Some(result)
    }

    /// Stop this link for all its handles, say goodbye to the computer, and
    /// wait until the connection has ended, for at most 10 seconds.
    ///
    /// Call this when your app goes to the background and the system may stop
    /// it soon. A computer that gets no goodbye takes the end for a lost
    /// connection, and may send an alert for a question that waits there. Other
    /// links of the coordinator go on. When the app returns, start a new link
    /// with [`ClientCoordinator::reconnect_leaf`]; it settles a change whose
    /// outcome isn't known yet.
    pub async fn close(&self) {
        self.link.stop.cancel();
        let mut current = self.current.clone();
        // The task drops its end when it is done.
        while current.changed().await.is_ok() {}
    }

    /// Fence new work on the entire coordinator and await its driver, origin
    /// writes, and started store work. All links on this coordinator stop.
    pub async fn shutdown(&self) {
        self.engine.shutdown().await;
    }
}

impl<S: ClientStore> ClientCoordinator<S> {
    /// Dial and install one ordinary leaf session. Direct addresses start in
    /// order, 250 ms apart and at most four at a time, and the first one whose
    /// handshake proves the computer's key wins. The relay joins after 500 ms,
    /// or as soon as no address is left; it is available only to the lower
    /// static key.
    ///
    /// Addresses in private networks that this device isn't in
    /// ([`DirectAddresses::routed`]) come last. All of them get a connect at
    /// once, but only the first that accepts gets a handshake, and the relay
    /// doesn't wait for them. If something other than the computer answers at
    /// one, that address is left out for 5 minutes, unless this device's own
    /// networks change.
    pub async fn dial_leaf(
        &self,
        config: &LeafDialConfig,
    ) -> Result<OriginSession, LeafSessionError> {
        let _reservation = self.reserve_ordinary_leaf(config.peer)?;
        self.dial_leaf_attempt(config, &config.direct, None, None)
            .await
            .map(|(session, _)| session)
    }

    pub(crate) async fn dial_leaf_attempt(
        &self,
        config: &LeafDialConfig,
        direct: &DirectAddresses,
        round: Observer<'_>,
        departure: Option<&Arc<DepartureDial>>,
    ) -> Result<(OriginSession, JoinHandle<LeafExit>), LeafSessionError> {
        self.work
            .run_ordered(async {
                tokio::select! {
                    biased;
                    () = self.work.stopping() => Err(CoordinatorError::Stopped.into()),
                    result = self.try_leaf_carriers(config, direct, round, departure) => result,
                }
            })
            .await?
    }

    async fn try_leaf_carriers(
        &self,
        config: &LeafDialConfig,
        direct: &DirectAddresses,
        round: Observer<'_>,
        departure: Option<&Arc<DepartureDial>>,
    ) -> Result<(OriginSession, JoinHandle<LeafExit>), LeafSessionError> {
        let admitted = move || self.leaf_peer_admission(config.peer);
        let hello = LeafHello {
            device_name: config.device_name.clone(),
            app_version: config.app_version.clone(),
            max_body_bytes: config
                .max_body_bytes
                .clamp(MIN_MAX_BODY_BYTES, DEFAULT_MAX_BODY_BYTES),
            departure: departure.cloned(),
        };
        let not_admitted_or_dial = |error| match error {
            DialError::NotAdmitted => LeafSessionError::NotAdmitted,
            error => LeafSessionError::Dial(error),
        };
        let steps = direct
            .near()
            .iter()
            .map(|address| -> Step<'_, LeafCarrier> {
                Box::pin(async move {
                    let admitted = observed(
                        round,
                        admitted().await.map_err(LeafSessionError::Coordinator),
                        direct_failure,
                    )?;
                    let result = connect_leaf_candidate(
                        self.connector.as_ref(),
                        Arc::clone(&config.identity),
                        config.peer,
                        address,
                        std::future::ready(admitted),
                    )
                    .await
                    .map(|(stream, noise)| LeafCarrier::Direct(stream, noise))
                    .map_err(not_admitted_or_dial);
                    observed(round, result, direct_failure)
                })
            })
            .collect();
        let routed = self.left_out.allowed(config.peer, direct);
        let routed = (!routed.is_empty()).then(|| -> Step<'_, LeafCarrier> {
            Box::pin(async move {
                let admitted = observed(
                    round,
                    admitted().await.map_err(LeafSessionError::Coordinator),
                    routed_failure,
                )?;
                let result = connect_routed(
                    self.connector.as_ref(),
                    Arc::clone(&config.identity),
                    config.peer,
                    &routed,
                    std::future::ready(admitted),
                    |address| {
                        self.left_out
                            .leave_out(config.peer, direct.own_networks(), address);
                    },
                )
                .await
                .map(|(stream, noise)| LeafCarrier::Direct(stream, noise))
                .map_err(not_admitted_or_dial);
                observed(round, result, routed_failure)
            })
        });
        let relay = config
            .usable_relay()
            .map(|(control, signer)| -> Step<'_, LeafCarrier> {
                Box::pin(async move {
                    let result = self.connect_relay(config, control, signer.as_ref()).await;
                    observed(round, result, |error| {
                        relay_failure(error, control.is_connected())
                    })
                })
            });
        race(steps, routed, relay, |carrier| {
            let hello = hello.clone();
            let attempt = Some(attempt_id());
            Box::pin(async move {
                let result = match carrier {
                    LeafCarrier::Direct(stream, noise) => {
                        self.open_leaf_with_attempt(stream, noise, hello, attempt, round)
                            .await
                    }
                    LeafCarrier::Relay(pipe, noise) => {
                        self.open_leaf_with_attempt(*pipe, noise, hello, attempt, round)
                            .await
                    }
                };
                if departure.is_some_and(|departure| departure.removed()) {
                    // This is a refusal from the authenticated peer, not a
                    // carrier failure that another address could repair.
                    return Err(LeafSessionError::Hello(HelloError::PeerBye {
                        code: RECIPIENT_TOMBSTONED_BYE.into(),
                    }));
                }
                observed(round, result, opening_failure)
            })
        })
        .await
    }

    async fn connect_relay(
        &self,
        config: &LeafDialConfig,
        control: &RelayControlHandle,
        signer: &dyn CloudSigner,
    ) -> Result<LeafCarrier, LeafSessionError> {
        let unreadable = std::sync::Mutex::new(None);
        let admitted = || self.check_leaf_admission(config.peer, &unreadable);
        let ticket = request_leaf_relay_grant(control, config.peer, admitted)
            .await
            .map_err(|err| match err {
                DialError::NotAdmitted => unreadable
                    .into_inner()
                    .ok()
                    .flatten()
                    .map_or(LeafSessionError::NotAdmitted, LeafSessionError::Coordinator),
                other => LeafSessionError::Dial(other),
            })?;
        if ticket.grant().side != PipeSide::A {
            return Err(LeafSessionError::Relay(RelayDialError::BadGrant(
                "ordinary outbound relay must be side A".into(),
            )));
        }
        let mut carrier = open_relay_pipe(
            config.identity.as_ref(),
            signer,
            config.peer,
            &ticket,
            |_| {},
        )
        .await
        .map_err(LeafSessionError::Relay)?;
        let noise = initiate_relay_noise(&mut carrier, Arc::clone(&config.identity), config.peer)
            .await
            .map_err(LeafSessionError::Relay)?;
        Ok(LeafCarrier::Relay(Box::new(carrier), noise))
    }

    /// Start retrying until this leaf link is dropped or the coordinator shuts
    /// down. A reconnect repeats admission and hello, and holds new change
    /// requests until the peer has said what became of the earlier ones whose
    /// outcome is unknown. One that is still running holds up only those that
    /// have to wait for it; see [`crate::ChangeOrder`].
    ///
    /// The wait between two attempts grows. It ends at once when the account
    /// connection comes up, if the last attempt failed without it and this
    /// device may use the relay. It also ends at once when the account service
    /// says that the computer has come online.
    pub fn reconnect_leaf(
        self: &Arc<Self>,
        config: LeafDialConfig,
    ) -> Result<ReconnectingSession<S>, CoordinatorError> {
        let reservation = self.reserve_ordinary_leaf(config.peer)?;
        let (report, receive) = LinkReport::new(config.peer, Arc::clone(&self.sleep_clock));
        let (direct, addresses) = watch::channel(config.direct.clone());
        let (dial_now, dial_requests) = watch::channel(0);
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        let engine = Arc::clone(self);
        self.work.spawn(async move {
            // Shutdown ends the loop itself, between attempts or once the
            // connected session's route task has said goodbye; see
            // `reconnect_loop`.
            let leaving = tokio::select! {
                biased;
                () = report.unused() => true,
                () = stopped.cancelled() => true,
                () = engine.reconnect_loop(config, &report, addresses, dial_requests) => false,
                () = report.end_restarts() => false,
            };
            if leaving {
                report.say_goodbye().await;
            }
            report.close();
            drop(reservation);
        })?;
        Ok(ReconnectingSession {
            engine: Arc::clone(self),
            current: receive,
            link: Arc::new(LinkControl {
                direct,
                dial_now,
                stop,
                check: Mutex::new(None),
            }),
        })
    }

    async fn reconnect_loop(
        &self,
        config: LeafDialConfig,
        report: &LinkReport,
        mut addresses: watch::Receiver<DirectAddresses>,
        mut dial_requests: watch::Receiver<u64>,
    ) {
        let mut backoff = DIAL_BACKOFF_INITIAL;
        let account = config.relay.as_ref().map(|(control, _)| control);
        let look = || account.map(|control| (control, control.look_at(&config.peer)));
        loop {
            // Look before the round: the computer can come online while the
            // round runs, but after the tries that needed it have failed.
            let mut seen = look();
            let direct = addresses.borrow_and_update().clone();
            let round = Round::new(report);
            // The account connection to wait for, if the round failed without it.
            let mut missing_account = None;
            let attempt = tokio::select! {
                biased;
                () = self.work.stopping() => return,
                attempt = self.dial_leaf_attempt(&config, &direct, Some(&round), None) => attempt,
            };
            match attempt {
                Ok((session, routed)) => {
                    // This connection answers every request made before it.
                    dial_requests.mark_unchanged();
                    report.connected(session);
                    // On shutdown the session's route task ends it: the
                    // driver's owner queues `fed_shutdown` and the route task
                    // waits, bounded, for the driver to report Closed. So the
                    // route task is awaited even then; closing the session here
                    // would fence it before the bye is written.
                    let exit = routed.await.ok();
                    if exit == Some(LeafExit::AccountDeleted) {
                        report.ended(TerminalReason::AccountDeleted);
                        return;
                    }
                    report.disconnected(exit);
                    if self.work.is_stopped() {
                        return;
                    }
                    backoff = DIAL_BACKOFF_INITIAL;
                    seen = look();
                    if exit == Some(LeafExit::Rotation) {
                        continue;
                    }
                }
                Err(error) => {
                    if let Some(reason) = error.terminal_reason() {
                        report.ended(reason);
                        return;
                    }
                    let account_connected = account.is_some_and(|control| control.is_connected());
                    // It can also have come up since the relay was tried.
                    missing_account = config
                        .usable_relay()
                        .filter(|_| !account_connected || round.missed_account_connection())
                        .map(|(control, _)| control);
                    let mut failure = round.failure(&error, account_connected);
                    if failure.reason == AwayReason::NotPaired {
                        failure = self.check_missing_pairing(config.peer, failure).await;
                    }
                    report.round_failed(failure);
                }
            }
            let wait = if report.is_restarting() {
                RESTART_DIAL_WAIT
            } else {
                next_dial_delay(&mut backoff, DIAL_BACKOFF_CAP)
            };
            let account_connected = async {
                match missing_account {
                    Some(control) => control.connected().await,
                    None => std::future::pending().await,
                }
            };
            let came_online = async {
                match seen {
                    Some((control, seen)) => control.came_online(config.peer, seen).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = self.work.stopping() => return,
                () = tokio::time::sleep(wait) => {},
                () = account_connected => backoff = DIAL_BACKOFF_INITIAL,
                () = came_online => backoff = DIAL_BACKOFF_INITIAL,
                update = addresses.changed() => {
                    if update.is_err() { return; }
                    backoff = DIAL_BACKOFF_INITIAL;
                }
                request = dial_requests.changed() => {
                    if request.is_err() { return; }
                    backoff = DIAL_BACKOFF_INITIAL;
                }
            }
        }
    }

    /// The dial also refuses a computer whose pairing can't be read. Say that
    /// it isn't paired only if the store says so, because an app would offer to
    /// pair again.
    async fn check_missing_pairing(&self, peer: PublicKey, failure: Failure) -> Failure {
        let paired = self
            .store_call(move |store| Ok(store.is_pinned(peer)? && !store.is_tombstoned(peer)?))
            .await;
        match paired {
            Ok(false) => failure,
            Ok(true) => Failure {
                reason: AwayReason::Failed,
                ..failure
            },
            Err(error) => Failure {
                reason: AwayReason::Failed,
                detail: error.to_string(),
            },
        }
    }
}

fn attempt_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// The current engine's device-side pairing state for the relay a target
/// computer opens toward this device during remote pairing (fed-wire §3.10,
/// mode 02: the target dials because its key sorts lower). A leaf
/// with no hook declines unsolicited grants even for pinned peers.
#[async_trait]
pub trait TargetRelayPairing: Send + Sync {
    /// Nonblocking lookup of the current, unconsumed attempt naming this peer.
    /// IDs must not be reused within this engine. Do not return an attempt
    /// loaded from a different engine or recover from uncertain state.
    fn current_attempt(&self, peer: PublicKey) -> Option<u64>;

    /// Confirm that the nonblocking lookup still names the durable pending start.
    /// A backend read error must decline. No store work may run on the relay reader.
    async fn admit_attempt(&self, peer: PublicKey, attempt: u64) -> bool {
        self.current_attempt(peer) == Some(attempt)
    }

    /// Run the rest of the pairing ceremony on the pipe opened by the target
    /// computer. This transport does not exchange ordinary hello.
    /// Before sending pairing secrets, verify the target's first encrypted
    /// window frame and durably bind its window ID and generation to `attempt`.
    async fn accept(&self, attempt: u64, carrier: RelayCarrier, noise: NoiseSession);
}

impl<S: ClientStore> ClientCoordinator<S> {
    /// Route a grant delivered by [`ControlHooks::unsolicited_grant`](crate::control::ControlHooks::unsolicited_grant). Only a side-B
    /// grant from a lower-key target named by this engine's pending ceremony may
    /// open a websocket. `None` declines it without opening a socket. The task
    /// is tracked for shutdown and returns whether it reached the pairing hook.
    pub fn route_leaf_relay(
        self: &Arc<Self>,
        identity: Arc<dyn IdentityProvider>,
        signer: Arc<dyn CloudSigner>,
        ticket: RelayGrantTicket,
        pairing: Option<Arc<dyn TargetRelayPairing>>,
    ) -> Result<JoinHandle<Result<bool, LeafSessionError>>, CoordinatorError> {
        let engine = Arc::clone(self);
        self.work.spawn(async move {
            tokio::select! {
                biased;
                () = engine.work.stopping() => Err(CoordinatorError::Stopped.into()),
                result = engine.redeem_target_relay(identity, signer, ticket, pairing) => result,
            }
        })
    }

    async fn redeem_target_relay(
        &self,
        identity: Arc<dyn IdentityProvider>,
        signer: Arc<dyn CloudSigner>,
        ticket: RelayGrantTicket,
        pairing: Option<Arc<dyn TargetRelayPairing>>,
    ) -> Result<bool, LeafSessionError> {
        let Some(pairing) = pairing else {
            return Ok(false);
        };
        if ticket.grant().side != PipeSide::B || ticket.grant().of_seq.is_some() {
            return Ok(false);
        }
        let Ok(peer) = PublicKey::from_hex(&ticket.grant().peer) else {
            return Ok(false);
        };
        if !lower_pubkey_initiates(peer, identity.public_key()) {
            return Ok(false);
        }
        let Some(attempt) = pairing.current_attempt(peer) else {
            return Ok(false);
        };
        if !self
            .target_relay_admitted(pairing.as_ref(), peer, attempt)
            .await
        {
            return Ok(false);
        }
        let mut carrier =
            open_relay_pipe(identity.as_ref(), signer.as_ref(), peer, &ticket, |_| {})
                .await
                .map_err(LeafSessionError::Relay)?;
        let mut hold = None;
        let noise = timeout(HANDSHAKE_TIMEOUT, async {
            let msg1 = read_handshake_record::<96>(&mut carrier)
                .await
                .map_err(map_relay_noise_error)?;
            let handshake = remote_pairing_trial(&msg1, identity, Purpose::Pair, Mode::TargetRelay)
                .map_err(map_relay_noise_error)?;
            let Some(handshake) = handshake.filter(|hs| hs.initiator_static == peer) else {
                return Ok(None);
            };
            if !self
                .target_relay_admitted(pairing.as_ref(), peer, attempt)
                .await
            {
                return Ok(None);
            }
            let Some(permit) = self.pairing.try_side_b_hold(peer, attempt) else {
                return Ok(None);
            };
            if pairing.current_attempt(peer) != Some(attempt) {
                return Ok(None);
            }
            hold = Some(permit);
            let noise = handshake
                .finish()
                .map_err(map_relay_noise_error)?
                .send_message2(&mut carrier)
                .await
                .map_err(map_relay_noise_error)?;
            Ok(Some(noise))
        })
        .await
        .map_err(|_| LeafSessionError::Relay(RelayDialError::Noise("handshake timed out".into())))?
        .map_err(LeafSessionError::Relay)?;
        let Some(noise) = noise else {
            return Ok(false);
        };
        pairing.accept(attempt, carrier, noise).await;
        drop(hold);
        Ok(true)
    }

    async fn target_relay_admitted(
        &self,
        pairing: &dyn TargetRelayPairing,
        peer: PublicKey,
        attempt: u64,
    ) -> bool {
        matches!(
            self.store_call(move |store| store.is_tombstoned(peer))
                .await,
            Ok(false)
        ) && pairing.admit_attempt(peer, attempt).await
            && pairing.current_attempt(peer) == Some(attempt)
    }
}
