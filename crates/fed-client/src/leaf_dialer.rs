//! Dial-only transport acquisition, relay routing, and reconnect lifetime.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, PoisonError,
};

use async_trait::async_trait;
use fed_core::{
    identity::{CloudSigner, IdentityProvider, PublicKey},
    pairing::remote_pairing_trial,
    profile::{DEFAULT_MAX_BODY_BYTES, MIN_MAX_BODY_BYTES},
    rdv::{lower_pubkey_initiates, PipeSide},
    remote_pair::{Mode, Purpose},
    transport::{read_handshake_record, NoiseSession, HANDSHAKE_TIMEOUT},
};
use tokio::{sync::watch, task::JoinHandle, time::timeout};

use crate::{
    control::{RelayControlHandle, RelayGrantTicket},
    dial::{
        connect_leaf_candidate, next_dial_delay, request_leaf_relay_grant, DialError, DirectStream,
        DIAL_BACKOFF_CAP, DIAL_BACKOFF_INITIAL,
    },
    leaf_session::{LeafHello, ObserveEpoch},
    link_check::session_works,
    map_relay_noise_error,
    race::{race, Step},
    relay_pipe::{initiate_relay_noise, open_relay_pipe},
    renewal::TerminalReason,
    AppliedCatalog, ClientCoordinator, ClientStore, CoordinatorError, LeafSessionError, LinkCheck,
    OriginSession, RelayCarrier, RelayDialError,
};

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
    /// The pinned public key expected in the Noise handshake.
    pub peer: PublicKey,
    /// Direct TCP addresses, in preference order, such as `192.0.2.1:9444`.
    pub direct: Vec<String>,
    /// Control handle and signer when the peer has a relay candidate. The leaf
    /// can use it only when its key sorts lower than the peer's.
    pub relay: Option<(RelayControlHandle, Arc<dyn CloudSigner>)>,
    /// The largest reply body this device takes, from 4,096 bytes to 16 MiB;
    /// a value outside that range counts as the nearest bound. The computer
    /// refuses a call whose reply is larger with `fed_body_too_large`. Lower
    /// it on a device with little memory.
    pub max_body_bytes: u64,
}

impl LeafDialConfig {
    /// A configuration without any address or relay, with the default body
    /// limit of 16 MiB.
    pub fn new(identity: Arc<dyn IdentityProvider>, device_name: String, peer: PublicKey) -> Self {
        Self {
            identity,
            device_name,
            peer,
            direct: Vec::new(),
            relay: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// A reconnecting ordinary leaf link. Clones observe the same current session.
/// Use one reconnecting link per peer on a coordinator. Dropping the last link
/// handle stops that link without blocking; engine handover requires shutdown.
pub struct ReconnectingSession<S> {
    engine: Arc<ClientCoordinator<S>>,
    current: watch::Receiver<LeafLinkState>,
    link: Arc<LinkControl>,
}

/// What the handles of one link tell its reconnect loop.
struct LinkControl {
    direct: watch::Sender<Vec<String>>,
    /// Counts requests to dial without waiting for the backoff.
    dial_now: watch::Sender<u64>,
    /// The check in progress, or the last one.
    check: Mutex<Option<watch::Receiver<Option<LinkCheck>>>>,
}

impl LinkControl {
    fn dial_now(&self) {
        self.dial_now.send_modify(|count| *count += 1);
    }
}

enum LeafLinkState {
    Disconnected,
    Connected(Box<OriginSession>),
    PoisonedEpoch(String),
    Terminal(TerminalReason),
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
        let session = match &*self.current.borrow() {
            LeafLinkState::Connected(session) => session.as_ref().clone(),
            LeafLinkState::Disconnected
            | LeafLinkState::PoisonedEpoch(_)
            | LeafLinkState::Terminal(_) => return None,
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
    /// Returns [`CoordinatorError::PoisonedEpoch`] while activation is blocked:
    /// recovery found the peer's change log contradicting this client's record
    /// at the peer's current ledger epoch (the generation of that log), so no
    /// session is installed at that epoch. The link checks for a new epoch at the
    /// maximum backoff, or sooner when the host updates its direct candidates.
    pub async fn session(&self) -> Result<OriginSession, CoordinatorError> {
        let mut current = self.current.clone();
        let session = tokio::select! {
            biased;
            () = self.engine.work.stopping() => return Err(CoordinatorError::Stopped),
            session = current.wait_for(|session| match session {
                LeafLinkState::Connected(session) => session.accepting_calls(),
                LeafLinkState::PoisonedEpoch(_) | LeafLinkState::Terminal(_) => true,
                LeafLinkState::Disconnected => false,
            }) => session.map_err(|_| CoordinatorError::Stopped)?,
        };
        match &*session {
            LeafLinkState::Connected(session) => Ok(session.as_ref().clone()),
            LeafLinkState::PoisonedEpoch(_) => Err(CoordinatorError::PoisonedEpoch),
            LeafLinkState::Terminal(reason) => Err(CoordinatorError::Terminal(reason.clone())),
            LeafLinkState::Disconnected => Err(CoordinatorError::Stopped),
        }
    }

    /// Replace direct addresses for subsequent attempts, waking a link in backoff.
    /// An installed session and an attempt already in progress are not interrupted.
    pub fn update_direct_candidates(&self, candidates: Vec<String>) {
        self.link.direct.send_replace(candidates);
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
    ///   network round trip; the check gives up after 1.5 seconds, or up to 10
    ///   while a large reply is still arriving.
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
        if self.engine.work.is_stopped() {
            return LinkCheck::Ended;
        }
        let session = match &*self.current.borrow() {
            LeafLinkState::Connected(session) => Some(session.as_ref().clone()),
            LeafLinkState::Disconnected | LeafLinkState::PoisonedEpoch(_) => None,
            LeafLinkState::Terminal(_) => return LinkCheck::Ended,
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
    /// coordinator has stopped.
    fn join_check(&self, session: OriginSession) -> Option<watch::Receiver<Option<LinkCheck>>> {
        let mut check = self
            .link
            .check
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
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
    pub async fn dial_leaf(
        &self,
        config: &LeafDialConfig,
    ) -> Result<OriginSession, LeafSessionError> {
        self.dial_leaf_attempt(config, &config.direct, None)
            .await
            .map(|(session, _)| session)
    }

    async fn dial_leaf_attempt(
        &self,
        config: &LeafDialConfig,
        direct: &[String],
        observe_epoch: ObserveEpoch<'_>,
    ) -> Result<(OriginSession, JoinHandle<crate::leaf_session::LeafExit>), LeafSessionError> {
        self.work
            .run_ordered(async {
                tokio::select! {
                    biased;
                    () = self.work.stopping() => Err(CoordinatorError::Stopped.into()),
                    result = self.try_leaf_carriers(config, direct, observe_epoch) => result,
                }
            })
            .await?
    }

    async fn try_leaf_carriers(
        &self,
        config: &LeafDialConfig,
        direct: &[String],
        observe_epoch: ObserveEpoch<'_>,
    ) -> Result<(OriginSession, JoinHandle<crate::leaf_session::LeafExit>), LeafSessionError> {
        let admitted = move || self.leaf_peer_admitted(config.peer);
        let hello = LeafHello {
            device_name: config.device_name.clone(),
            max_body_bytes: config
                .max_body_bytes
                .clamp(MIN_MAX_BODY_BYTES, DEFAULT_MAX_BODY_BYTES),
        };
        let steps = direct
            .iter()
            .map(|address| -> Step<'_, LeafCarrier> {
                Box::pin(async move {
                    connect_leaf_candidate(
                        self.connector.as_ref(),
                        Arc::clone(&config.identity),
                        config.peer,
                        address,
                        admitted(),
                    )
                    .await
                    .map(|(stream, noise)| LeafCarrier::Direct(stream, noise))
                    .map_err(|error| match error {
                        DialError::NotAdmitted => LeafSessionError::NotAdmitted,
                        error => LeafSessionError::Dial(error),
                    })
                })
            })
            .collect();
        let relay = config
            .relay
            .as_ref()
            .filter(|_| lower_pubkey_initiates(config.identity.public_key(), config.peer))
            .map(|(control, signer)| -> Step<'_, LeafCarrier> {
                Box::pin(self.connect_relay(config, control, signer.as_ref()))
            });
        race(steps, relay, |carrier| {
            let hello = hello.clone();
            let attempt = Some(attempt_id());
            Box::pin(async move {
                match carrier {
                    LeafCarrier::Direct(stream, noise) => {
                        self.open_leaf_with_attempt(stream, noise, hello, attempt, observe_epoch)
                            .await
                    }
                    LeafCarrier::Relay(pipe, noise) => {
                        self.open_leaf_with_attempt(*pipe, noise, hello, attempt, observe_epoch)
                            .await
                    }
                }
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
        let admitted = || self.leaf_peer_admitted(config.peer);
        let ticket = request_leaf_relay_grant(control, config.peer, admitted)
            .await
            .map_err(|err| match err {
                DialError::NotAdmitted => LeafSessionError::NotAdmitted,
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
    /// requests until earlier ones whose outcome is unknown have been
    /// reconciled with the peer.
    pub fn reconnect_leaf(
        self: &Arc<Self>,
        config: LeafDialConfig,
    ) -> Result<ReconnectingSession<S>, CoordinatorError> {
        let (current, receive) = watch::channel(LeafLinkState::Disconnected);
        let (direct, addresses) = watch::channel(config.direct.clone());
        let (dial_now, dial_requests) = watch::channel(0);
        let engine = Arc::clone(self);
        self.work.spawn(async move {
            // Shutdown ends the loop itself, between attempts or once the
            // connected session's route task has said goodbye; see
            // `reconnect_loop`.
            tokio::select! {
                biased;
                () = current.closed() => {},
                () = engine.reconnect_loop(config, &current, addresses, dial_requests) => {},
            }
            current.send_if_modified(|state| {
                if let LeafLinkState::Connected(session) = state {
                    session.close();
                    *state = LeafLinkState::Disconnected;
                    true
                } else {
                    false
                }
            });
        })?;
        Ok(ReconnectingSession {
            engine: Arc::clone(self),
            current: receive,
            link: Arc::new(LinkControl {
                direct,
                dial_now,
                check: Mutex::new(None),
            }),
        })
    }

    async fn reconnect_loop(
        &self,
        config: LeafDialConfig,
        current: &watch::Sender<LeafLinkState>,
        mut addresses: watch::Receiver<Vec<String>>,
        mut dial_requests: watch::Receiver<u64>,
    ) {
        let mut backoff = DIAL_BACKOFF_INITIAL;
        loop {
            let direct = addresses.borrow_and_update().clone();
            let reset_backoff = AtomicBool::new(false);
            let observe_epoch = |epoch: &str, poisoned| {
                let changed = current.send_if_modified(|state| {
                    if poisoned {
                        if matches!(state, LeafLinkState::PoisonedEpoch(previous) if previous.as_str() == epoch) {
                            return false;
                        }
                        *state = LeafLinkState::PoisonedEpoch(epoch.to_owned());
                    } else if matches!(state, LeafLinkState::PoisonedEpoch(previous) if previous.as_str() != epoch) {
                        *state = LeafLinkState::Disconnected;
                    } else {
                        return false;
                    }
                    true
                });
                if changed && poisoned {
                    tracing::error!(target: "fed_client", peer = %config.peer.fingerprint(), %epoch, "leaf activation refused for poisoned ledger epoch");
                } else if changed {
                    reset_backoff.store(true, Ordering::Relaxed);
                }
            };
            let attempt = tokio::select! {
                biased;
                () = self.work.stopping() => return,
                attempt = self.dial_leaf_attempt(&config, &direct, Some(&observe_epoch)) => attempt,
            };
            if reset_backoff.load(Ordering::Relaxed) {
                backoff = DIAL_BACKOFF_INITIAL;
            }
            match attempt {
                Ok((session, routed)) => {
                    // This connection answers every request made before it.
                    dial_requests.mark_unchanged();
                    current.send_replace(LeafLinkState::Connected(Box::new(session)));
                    // On shutdown the session's route task ends it: the
                    // driver's owner queues `fed_shutdown` and the route task
                    // waits, bounded, for the driver to report Closed. So the
                    // route task is awaited even then; closing the session here
                    // would fence it before the bye is written.
                    let exit = routed.await.ok();
                    if exit == Some(crate::leaf_session::LeafExit::AccountDeleted) {
                        current
                            .send_replace(LeafLinkState::Terminal(TerminalReason::AccountDeleted));
                        return;
                    }
                    current.send_replace(LeafLinkState::Disconnected);
                    if self.work.is_stopped() {
                        return;
                    }
                    backoff = DIAL_BACKOFF_INITIAL;
                    if exit == Some(crate::leaf_session::LeafExit::Rotation) {
                        continue;
                    }
                }
                Err(LeafSessionError::Coordinator(CoordinatorError::PoisonedEpoch)) => {}
                Err(error) => {
                    if let Some(reason) = error.terminal_reason() {
                        current.send_replace(LeafLinkState::Terminal(reason));
                        return;
                    }
                    tracing::debug!(target: "fed_client", "leaf reconnect attempt failed: {error}")
                }
            }
            let wait = if matches!(*current.borrow(), LeafLinkState::PoisonedEpoch(_)) {
                DIAL_BACKOFF_CAP
            } else {
                next_dial_delay(&mut backoff, DIAL_BACKOFF_CAP)
            };
            tokio::select! {
                biased;
                () = self.work.stopping() => return,
                () = tokio::time::sleep(wait) => {},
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
