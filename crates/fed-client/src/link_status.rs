//! What a reconnecting link knows about its computer, and why the computer
//! isn't there.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use fed_core::{
    identity::PublicKey,
    session::{HelloError, OlderSide},
    time::{LastHeard, SleepClock},
    transport::TransportError,
};
use tokio::{
    sync::{watch, Notify},
    time::{sleep_until, Instant},
};

use crate::{
    dial::DialError, leaf_session::LeafExit, renewal::TerminalReason, LeafSessionError,
    OriginSession, RelayDialError,
};

/// How long the announcement of a restart explains that a computer is away.
const RESTART_WINDOW: Duration = Duration::from_secs(60);

/// The state of a link to one computer. It says nothing to people and holds no
/// addresses: each app has its own words.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkStatus {
    /// The library is connecting, and nothing has failed since the last
    /// connection or the start. A short interruption shows only this.
    Connecting,
    /// There is a connection.
    Connected,
    /// There is no connection, for this reason. The library keeps trying.
    Away(AwayReason),
    /// The link has ended for good. The value is the same as in
    /// [`CoordinatorError::Terminal`](crate::CoordinatorError::Terminal).
    Ended(TerminalReason),
    /// The app stopped the library.
    Stopped,
}

/// Why there is no connection to a computer.
///
/// One attempt tries several addresses and then the account's relay. If they
/// fail for different reasons, this is the one that says most.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AwayReason {
    /// The computer said that it restarts. This lasts until it is back, or for
    /// 60 seconds at most. After that the reason of the last failed attempt
    /// takes its place.
    Restarting,
    /// This device has no way to the network at all.
    NoNetwork,
    /// Nobody answered: no address works, and the account's relay doesn't
    /// reach the computer. It may be switched off, asleep or offline.
    NotAnswering,
    /// Local addresses did not answer and this device's own account connection
    /// was down, so the relay could not be asked.
    AccountUnreachable,
    /// Something at the computer's address closed the connection without a
    /// word. A computer does that to a device that it doesn't know, or doesn't
    /// know any more. After several in a row, the pairing was probably removed
    /// on the computer. But another device that got the computer's old address
    /// does the same, so an app must not remove the pairing by itself. If the
    /// computer could say it, the reason is [`Self::RemovedByComputer`].
    ClosedWithoutAnswer,
    /// The computer said that it doesn't accept this device any more: somebody
    /// ended the pairing there, or this device was removed from the account.
    /// Pairing again helps in the first case. The computer proved its key
    /// before it said so, so this is certain, unlike
    /// [`Self::ClosedWithoutAnswer`].
    ///
    /// The library keeps trying. This reason stays until there is a connection
    /// again, and only [`Self::NoNetwork`] shows in between. The reason isn't
    /// saved, but the computer can send it in an open session or during the
    /// next direct connection, before hello.
    RemovedByComputer,
    /// This device itself doesn't have the pairing, or not any more: the
    /// computer isn't saved here, or the account removed it.
    NotPaired,
    /// The computer and this library share no version of their protocol, so one
    /// of the two needs an update. [`OlderSide::Us`] is this app. The library
    /// keeps trying, and connects once that is done.
    NoCommonVersion(OlderSide),
    /// The computer answered, but setting up the session failed, or this
    /// device couldn't use its own key. The log has the details.
    Failed,
}

impl AwayReason {
    /// Explains the connection state using the information the dialer has.
    pub fn cause(&self, target: &crate::CauseTarget<'_>) -> Option<fed_core::causes::Cause> {
        use fed_core::causes;
        let target = || target.value();
        Some(match self {
            Self::Restarting => causes::computer_restarting(target()),
            Self::NoNetwork => causes::no_network(),
            Self::NotAnswering => causes::computer_away(target(), None),
            Self::AccountUnreachable => causes::account_unreachable(None),
            Self::ClosedWithoutAnswer => causes::computer_hung_up(target()),
            Self::RemovedByComputer => causes::removed_by_computer(target()),
            Self::NotPaired => causes::not_paired(target()),
            Self::NoCommonVersion(OlderSide::Us) => causes::device_needs_update(),
            Self::NoCommonVersion(OlderSide::Them) => causes::computer_needs_update(target()),
            Self::Failed => causes::internal_fault(),
        })
    }
}

/// The lowercase code for a problem report's `reason` field of an [`AwayReason`].
fn away_reason_code(reason: AwayReason) -> &'static str {
    match reason {
        AwayReason::Restarting => "restarting",
        AwayReason::NoNetwork => "no_network",
        AwayReason::NotAnswering => "not_answering",
        AwayReason::AccountUnreachable => "account_unreachable",
        AwayReason::ClosedWithoutAnswer => "closed_without_answer",
        AwayReason::RemovedByComputer => "removed_by_computer",
        AwayReason::NotPaired => "not_paired",
        AwayReason::NoCommonVersion(OlderSide::Us) => "app_too_old",
        AwayReason::NoCommonVersion(OlderSide::Them) => "computer_too_old",
        AwayReason::Failed => "failed",
    }
}

/// What a link's reconnect loop has reached.
pub(crate) enum LinkPhase {
    Disconnected,
    Connected(Box<OriginSession>),
    Terminal(TerminalReason),
}

/// Everything the handles of a link can see of it.
pub(crate) struct LinkState {
    pub(crate) phase: LinkPhase,
    /// Why the last round failed, if one has since the last connection.
    failure: Option<Failure>,
    restarting: Option<Restart>,
    /// Whether the computer has ended the pairing since the last connection.
    removed_by_computer: bool,
}

/// Why something failed. The text is for the log only.
pub(crate) struct Failure {
    pub(crate) reason: AwayReason,
    pub(crate) detail: String,
}

/// A restart that the computer announced.
struct Restart {
    until: Instant,
    /// The timer behind `until` stands still while this device sleeps.
    announced: LastHeard,
}

impl LinkState {
    pub(crate) fn status(&self) -> LinkStatus {
        match &self.phase {
            LinkPhase::Connected(_) => LinkStatus::Connected,
            LinkPhase::Terminal(reason) => LinkStatus::Ended(reason.clone()),
            LinkPhase::Disconnected => {
                let failed = self.failure.as_ref().map(|failure| failure.reason);
                if self.removed_by_computer && failed != Some(AwayReason::NoNetwork) {
                    LinkStatus::Away(AwayReason::RemovedByComputer)
                } else if self.restarting.is_some() {
                    LinkStatus::Away(AwayReason::Restarting)
                } else if let Some(reason) = failed {
                    LinkStatus::Away(reason)
                } else {
                    LinkStatus::Connecting
                }
            }
        }
    }

    fn away(&self) -> Option<AwayReason> {
        match self.status() {
            LinkStatus::Away(reason) => Some(reason),
            _ => None,
        }
    }
}

/// The reconnect loop's side of [`LinkState`]. Every change goes through here,
/// so that the status, the session and the log agree.
pub(crate) struct LinkReport {
    state: watch::Sender<LinkState>,
    peer: PublicKey,
    clock: Arc<dyn SleepClock>,
    /// Wakes [`Self::end_restarts`] when a computer announces a restart.
    restart_announced: Notify,
    /// The ledger epoch whose contradiction the log has already.
    contradicting_epoch: Mutex<Option<String>>,
}

impl LinkReport {
    pub(crate) fn new(
        peer: PublicKey,
        clock: Arc<dyn SleepClock>,
    ) -> (Self, watch::Receiver<LinkState>) {
        let (state, receive) = watch::channel(LinkState {
            phase: LinkPhase::Disconnected,
            failure: None,
            restarting: None,
            removed_by_computer: false,
        });
        let report = Self {
            state,
            peer,
            clock,
            restart_announced: Notify::new(),
            contradicting_epoch: Mutex::default(),
        };
        (report, receive)
    }

    /// Wait until no handle of the link is left.
    pub(crate) async fn unused(&self) {
        self.state.closed().await;
    }

    pub(crate) fn is_restarting(&self) -> bool {
        self.state.borrow().restarting.is_some()
    }

    pub(crate) fn connected(&self, session: OriginSession) {
        self.update(|state| {
            state.phase = LinkPhase::Connected(Box::new(session));
            state.failure = None;
            state.restarting = None;
            state.removed_by_computer = false;
        });
    }

    /// The installed session ended, and `exit` says how, if that is known.
    pub(crate) fn disconnected(&self, exit: Option<LeafExit>) {
        self.update(|state| {
            state.phase = LinkPhase::Disconnected;
            match exit {
                Some(LeafExit::Restarting) => self.announce_restart(state),
                Some(LeafExit::RemovedByComputer) => state.removed_by_computer = true,
                _ => {}
            }
        });
    }

    /// The computer said that it restarts before its session was installed.
    fn restarting(&self) {
        self.update(|state| self.announce_restart(state));
    }

    fn announce_restart(&self, state: &mut LinkState) {
        state.restarting = Some(Restart {
            until: Instant::now() + RESTART_WINDOW,
            announced: LastHeard::new(Arc::clone(&self.clock)),
        });
        self.restart_announced.notify_one();
    }

    /// Every try of a round failed.
    pub(crate) fn round_failed(&self, failure: Failure) {
        self.update(|state| {
            state.removed_by_computer |= failure.reason == AwayReason::RemovedByComputer;
            state.failure = Some(failure);
            if state
                .restarting
                .as_ref()
                .is_some_and(|restart| restart.announced.age() >= RESTART_WINDOW)
            {
                state.restarting = None;
            }
        });
    }

    pub(crate) fn ended(&self, reason: TerminalReason) {
        self.update(|state| state.phase = LinkPhase::Terminal(reason));
    }

    /// Tell the computer that this device leaves on purpose.
    pub(crate) async fn say_goodbye(&self) {
        let session = match &self.state.borrow().phase {
            LinkPhase::Connected(session) => session.as_ref().clone(),
            _ => return,
        };
        session.leave().await;
    }

    /// Close the session of a link that has stopped.
    pub(crate) fn close(&self) {
        self.state.send_if_modified(|state| {
            let LinkPhase::Connected(session) = &state.phase else {
                return false;
            };
            session.close();
            state.phase = LinkPhase::Disconnected;
            true
        });
    }

    /// Log a contradiction once for each ledger epoch, not for each connection.
    fn record_contradicts(&self, epoch: &str) {
        let Ok(mut logged) = self.contradicting_epoch.lock() else {
            return;
        };
        if logged.as_deref() != Some(epoch) {
            log_contradicting_record(&self.peer.fingerprint(), epoch);
            *logged = Some(epoch.to_owned());
        }
    }

    /// Take an announced restart back when its time is over, also while a round
    /// is still running or the link waits. Never returns.
    pub(crate) async fn end_restarts(&self) {
        loop {
            let until = self
                .state
                .borrow()
                .restarting
                .as_ref()
                .map(|restart| restart.until);
            tokio::select! {
                () = self.restart_announced.notified() => {}
                () = sleep_until(until.unwrap_or_else(Instant::now)), if until.is_some() => {
                    // A connection may have ended this restart, and a newer
                    // one may have begun, while the timer ran.
                    self.update(|state| {
                        if state.restarting.as_ref().map(|restart| restart.until) == until {
                            state.restarting = None;
                        }
                    });
                }
            }
        }
    }

    /// Change the state, and log if that gives the link another reason to be
    /// away. Rounds that fail for the same reason again stay out of the log.
    fn update(&self, change: impl FnOnce(&mut LinkState)) {
        let mut news = None;
        self.state.send_modify(|state| {
            let before = state.away();
            change(state);
            let after = state.away();
            if after != before {
                news = after.map(|reason| {
                    let failure = state.failure.as_ref().filter(|last| last.reason == reason);
                    (reason, failure.map(|last| last.detail.clone()))
                });
            }
        });
        let peer = || self.peer.fingerprint();
        match news {
            None => {}
            Some((reason, Some(detail))) => {
                tracing::info!(target: "fed_client", peer_id = %peer(), reason = away_reason_code(reason), detail = %detail, "no connection to the computer");
            }
            Some((reason, None)) => {
                tracing::info!(target: "fed_client", peer_id = %peer(), reason = away_reason_code(reason), "no connection to the computer");
            }
        }
    }
}

/// Say in the log that a computer's record of changes contradicts this device's.
/// Sessions go on, but somebody should find out why the computer lost records.
pub(crate) fn log_contradicting_record(peer: &str, epoch: &str) {
    tracing::error!(target: "fed_client", peer_id = %peer, %epoch,
        "the computer's record of changes contradicts this device's; a change whose answer is lost stays unknown");
}

/// What one failed try says.
#[derive(Clone, Copy)]
pub(crate) enum Finding {
    Because(AwayReason),
    /// This device had no route to the address.
    NoRoute,
    /// The relay couldn't be asked, because the account connection was down.
    NoAccountConnection,
}

/// One round of tries, reported to its link while it runs.
pub(crate) struct Round<'a> {
    report: &'a LinkReport,
    tries: Mutex<Tries>,
}

pub(crate) type Observer<'a> = Option<&'a Round<'a>>;

#[derive(Default)]
struct Tries {
    worst: Option<Failure>,
    no_route: Option<String>,
    no_account_connection: bool,
}

impl<'a> Round<'a> {
    pub(crate) fn new(report: &'a LinkReport) -> Self {
        Self {
            report,
            tries: Mutex::default(),
        }
    }

    /// The computer's record of changes at this ledger epoch contradicts this
    /// device's.
    pub(crate) fn record_contradicts(&self, epoch: &str) {
        self.report.record_contradicts(epoch);
    }

    /// Whether the relay couldn't be asked, because the account connection was
    /// down.
    pub(crate) fn missed_account_connection(&self) -> bool {
        self.tries
            .lock()
            .is_ok_and(|tries| tries.no_account_connection)
    }

    /// The computer said that it restarts.
    pub(crate) fn restarting(&self) {
        self.report.restarting();
    }

    /// The computer said goodbye because it has ended the pairing, before its
    /// session was installed. `error` is what the try failed with.
    pub(crate) fn removed_by_computer(&self, error: &LeafSessionError) {
        self.note(Finding::Because(AwayReason::RemovedByComputer), error);
    }

    fn note(&self, finding: Finding, error: &LeafSessionError) {
        let Ok(mut tries) = self.tries.lock() else {
            return;
        };
        match finding {
            Finding::Because(reason) => {
                let known = tries.worst.as_ref().map(|worst| weight(worst.reason));
                if known < Some(weight(reason)) {
                    tries.worst = Some(Failure {
                        reason,
                        detail: error.to_string(),
                    });
                }
            }
            Finding::NoRoute => tries.no_route = Some(error.to_string()),
            Finding::NoAccountConnection => tries.no_account_connection = true,
        }
    }

    /// Why the whole round failed. `error` is what it ended with, and
    /// `account_connected` whether there is an account connection now.
    pub(crate) fn failure(self, error: &LeafSessionError, account_connected: bool) -> Failure {
        let because = |reason, detail| Failure { reason, detail };
        let Ok(tries) = self.tries.into_inner() else {
            return because(AwayReason::Failed, error.to_string());
        };
        if let Some(mut worst) = tries.worst {
            if worst.reason == AwayReason::NotAnswering && tries.no_account_connection {
                worst.reason = AwayReason::AccountUnreachable;
            }
            return worst;
        }
        match tries.no_route {
            // An account connection proves that there is a network.
            Some(detail) if !account_connected => because(AwayReason::NoNetwork, detail),
            Some(detail) => because(AwayReason::NotAnswering, detail),
            // Without an address there is no sign of a missing network: the
            // account service itself could be down.
            None if tries.no_account_connection => {
                because(AwayReason::AccountUnreachable, error.to_string())
            }
            None if matches!(error, LeafSessionError::NoCandidates) => {
                because(AwayReason::NotAnswering, error.to_string())
            }
            // No try failed, but something around them did.
            None => because(AwayReason::Failed, error.to_string()),
        }
    }
}

/// Which reason says more when the tries of one round differ.
fn weight(reason: AwayReason) -> u8 {
    match reason {
        AwayReason::Restarting => 0,
        AwayReason::NoNetwork => 1,
        AwayReason::NotAnswering | AwayReason::AccountUnreachable => 2,
        AwayReason::Failed => 3,
        AwayReason::ClosedWithoutAnswer => 4,
        AwayReason::NoCommonVersion(_) => 5,
        AwayReason::NotPaired => 6,
        AwayReason::RemovedByComputer => 7,
    }
}

/// Tell the round, if there is one, what a failed try says.
pub(crate) fn observed<T>(
    round: Observer<'_>,
    result: Result<T, LeafSessionError>,
    finding: impl FnOnce(&LeafSessionError) -> Finding,
) -> Result<T, LeafSessionError> {
    if let (Some(round), Err(error)) = (round, &result) {
        round.note(finding(error), error);
    }
    result
}

/// A direct address that led to no authenticated connection.
pub(crate) fn direct_failure(error: &LeafSessionError) -> Finding {
    Finding::Because(match error {
        LeafSessionError::NotAdmitted => AwayReason::NotPaired,
        LeafSessionError::Coordinator(_) => AwayReason::Failed,
        LeafSessionError::Dial(DialError::Connect(error)) if is_no_route(error) => {
            return Finding::NoRoute;
        }
        LeafSessionError::Dial(DialError::Noise(TransportError::Io(error)))
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            AwayReason::ClosedWithoutAnswer
        }
        LeafSessionError::Dial(DialError::Noise(TransportError::Provider(_))) => AwayReason::Failed,
        // This includes another program that answers in its own language:
        // whoever can't prove the computer's key isn't the computer.
        _ => AwayReason::NotAnswering,
    })
}

/// Whether an error of a connect says that this device has no way there.
/// `HostUnreachable` is missing on purpose. A computer that is switched off in
/// the same local network gives it, too, and so does a system that denies the
/// app access to the local network.
pub(crate) fn is_no_route(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::NetworkDown
    )
}

/// No address in another private network led to an authenticated connection.
/// If one closed without a word, that says nothing about the pairing: most
/// often it is somebody else's device.
pub(crate) fn routed_failure(error: &LeafSessionError) -> Finding {
    match direct_failure(error) {
        Finding::Because(AwayReason::ClosedWithoutAnswer) => {
            Finding::Because(AwayReason::NotAnswering)
        }
        finding => finding,
    }
}

/// The relay led to no authenticated connection.
pub(crate) fn relay_failure(error: &LeafSessionError, account_connected: bool) -> Finding {
    /// The relay's close code for "the other side closed" (rdv-wire §9).
    const PEER_CLOSED: u16 = 4005;
    Finding::Because(match error {
        LeafSessionError::NotAdmitted => AwayReason::NotPaired,
        LeafSessionError::Coordinator(_) => AwayReason::Failed,
        LeafSessionError::Relay(RelayDialError::RelayClosed {
            code: Some(PEER_CLOSED),
            stage: "noise",
            ..
        }) => AwayReason::ClosedWithoutAnswer,
        LeafSessionError::Relay(
            RelayDialError::NoiseProvider(_) | RelayDialError::PopProvider(_),
        ) => AwayReason::Failed,
        _ if account_connected => AwayReason::NotAnswering,
        _ => return Finding::NoAccountConnection,
    })
}

/// The computer proved its key, but no session came of it.
pub(crate) fn opening_failure(error: &LeafSessionError) -> Finding {
    Finding::Because(match error {
        LeafSessionError::NotAdmitted => AwayReason::NotPaired,
        LeafSessionError::Hello(HelloError::VersionUnsupported { older, .. }) => {
            AwayReason::NoCommonVersion(*older)
        }
        LeafSessionError::Hello(HelloError::PeerBye { code })
            if code == fed_core::session::RECIPIENT_TOMBSTONED_BYE =>
        {
            AwayReason::RemovedByComputer
        }
        _ => AwayReason::Failed,
    })
}
