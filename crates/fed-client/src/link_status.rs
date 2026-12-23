//! What a reconnecting link knows about its computer, and why the computer
//! isn't there.

use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use fed_core::{
    identity::PublicKey,
    time::{LastHeard, SleepClock},
    transport::TransportError,
};
use tokio::{
    sync::{watch, Notify},
    time::{sleep_until, Instant},
};

use crate::{
    dial::DialError, renewal::TerminalReason, CoordinatorError, LeafSessionError, OriginSession,
    RelayDialError,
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
    /// [`CoordinatorError::Terminal`].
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
    /// Something at the computer's address closed the connection without a
    /// word. A computer does that to a device that it doesn't know, or doesn't
    /// know any more. After several in a row, the pairing was probably removed
    /// on the computer. But another device that got the computer's old address
    /// does the same, so an app must not remove the pairing by itself.
    ClosedWithoutAnswer,
    /// This device itself doesn't have the pairing, or not any more: the
    /// computer isn't saved here, or the account removed it.
    NotPaired,
    /// The computer's record of changes contradicts this device's, as with
    /// [`CoordinatorError::PoisonedEpoch`]. It lasts until the computer begins a
    /// new record, which Callosum does each time it starts.
    RecordMismatch,
    /// The computer answered, but setting up the session failed, or this
    /// device couldn't use its own key. The log has the details.
    Failed,
}

/// The lowercase code for a problem report's `reason` field of an [`AwayReason`].
fn away_reason_code(reason: AwayReason) -> &'static str {
    match reason {
        AwayReason::Restarting => "restarting",
        AwayReason::NoNetwork => "no_network",
        AwayReason::NotAnswering => "not_answering",
        AwayReason::ClosedWithoutAnswer => "closed_without_answer",
        AwayReason::NotPaired => "not_paired",
        AwayReason::RecordMismatch => "record_mismatch",
        AwayReason::Failed => "failed",
    }
}

/// What a link's reconnect loop has reached.
pub(crate) enum LinkPhase {
    Disconnected,
    Connected(Box<OriginSession>),
    PoisonedEpoch(String),
    Terminal(TerminalReason),
}

/// Everything the handles of a link can see of it.
pub(crate) struct LinkState {
    pub(crate) phase: LinkPhase,
    /// Why the last round failed, if one has since the last connection.
    failure: Option<Failure>,
    restarting: Option<Restart>,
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
            LinkPhase::Disconnected | LinkPhase::PoisonedEpoch(_) => {
                if self.restarting.is_some() {
                    LinkStatus::Away(AwayReason::Restarting)
                } else if let Some(failure) = &self.failure {
                    LinkStatus::Away(failure.reason)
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
        });
        let report = Self {
            state,
            peer,
            clock,
            restart_announced: Notify::new(),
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

    pub(crate) fn is_poisoned(&self) -> bool {
        matches!(self.state.borrow().phase, LinkPhase::PoisonedEpoch(_))
    }

    pub(crate) fn connected(&self, session: OriginSession) {
        self.update(|state| {
            state.phase = LinkPhase::Connected(Box::new(session));
            state.failure = None;
            state.restarting = None;
        });
    }

    /// The installed session ended.
    pub(crate) fn disconnected(&self, restarting: bool) {
        self.update(|state| {
            state.phase = LinkPhase::Disconnected;
            if restarting {
                self.announce_restart(state);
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

    /// Take in whether the computer's current ledger epoch is poisoned.
    /// Returns whether that changed what the link knows.
    fn observe_epoch(&self, epoch: &str, poisoned: bool) -> bool {
        let mut changed = false;
        self.update(|state| {
            let known = match &state.phase {
                LinkPhase::PoisonedEpoch(known) => Some(known.as_str() == epoch),
                _ => None,
            };
            changed = if poisoned {
                known != Some(true)
            } else {
                known == Some(false)
            };
            if poisoned {
                state.phase = LinkPhase::PoisonedEpoch(epoch.to_owned());
                state.failure = Some(Failure {
                    reason: AwayReason::RecordMismatch,
                    detail: CoordinatorError::PoisonedEpoch.to_string(),
                });
            } else if changed {
                state.phase = LinkPhase::Disconnected;
            }
        });
        if changed && poisoned {
            tracing::error!(target: "fed_client", peer_id = %self.peer.fingerprint(), %epoch, "leaf activation refused for poisoned ledger epoch");
        }
        changed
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
            // Logged where the epoch was observed.
            Some((AwayReason::RecordMismatch, _)) => {}
            Some((reason, Some(detail))) => {
                tracing::info!(target: "fed_client", peer_id = %peer(), reason = away_reason_code(reason), detail = %detail, "no connection to the computer");
            }
            Some((reason, None)) => {
                tracing::info!(target: "fed_client", peer_id = %peer(), reason = away_reason_code(reason), "no connection to the computer");
            }
        }
    }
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
    new_epoch: AtomicBool,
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
            new_epoch: AtomicBool::new(false),
            tries: Mutex::default(),
        }
    }

    pub(crate) fn epoch(&self, epoch: &str, poisoned: bool) {
        if self.report.observe_epoch(epoch, poisoned) && !poisoned {
            self.new_epoch.store(true, Ordering::Relaxed);
        }
    }

    /// Whether the computer left a poisoned epoch behind.
    pub(crate) fn found_new_epoch(&self) -> bool {
        self.new_epoch.load(Ordering::Relaxed)
    }

    /// The computer said that it restarts.
    pub(crate) fn restarting(&self) {
        self.report.restarting();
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
        if let Some(worst) = tries.worst {
            return worst;
        }
        match tries.no_route {
            // An account connection proves that there is a network.
            Some(detail) if !account_connected => because(AwayReason::NoNetwork, detail),
            Some(detail) => because(AwayReason::NotAnswering, detail),
            // Without an address there is no sign of a missing network: the
            // account service itself could be down.
            None if tries.no_account_connection
                || matches!(error, LeafSessionError::NoCandidates) =>
            {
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
        AwayReason::NotAnswering => 2,
        AwayReason::Failed => 3,
        AwayReason::ClosedWithoutAnswer => 4,
        AwayReason::NotPaired => 5,
        AwayReason::RecordMismatch => 6,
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
        // `HostUnreachable` is missing on purpose. A computer that is switched
        // off in the same local network gives it, too, and so does a system
        // that denies the app access to the local network.
        LeafSessionError::Dial(DialError::Connect(error))
            if matches!(
                error.kind(),
                io::ErrorKind::NetworkUnreachable | io::ErrorKind::NetworkDown
            ) =>
        {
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

/// The relay led to no authenticated connection.
pub(crate) fn relay_failure(error: &LeafSessionError, account_connected: bool) -> Finding {
    /// The relay's close code for "the other side closed" (rdv-wire §9).
    const PEER_CLOSED: u16 = 4005;
    Finding::Because(match error {
        LeafSessionError::NotAdmitted => AwayReason::NotPaired,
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
        LeafSessionError::Coordinator(CoordinatorError::PoisonedEpoch) => {
            AwayReason::RecordMismatch
        }
        _ => AwayReason::Failed,
    })
}
