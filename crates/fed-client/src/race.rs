//! Racing a computer's direct addresses and the relay for one leaf link.
//!
//! A phone away from home knows several addresses of its computer, and most of
//! them lead nowhere from where it is. Trying them in turn would spend each
//! one's time limit before the relay gets a chance, so attempts overlap here.

use std::{collections::VecDeque, future::Future, pin::Pin, time::Duration};

use fed_core::{
    session::{HelloError, SessionSendError},
    transport::TransportError,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::time::{sleep_until, Instant};

use crate::{dial::DialError, CoordinatorError, LeafSessionError, ReconcileResult};

/// How long a direct attempt runs alone before the next one starts beside it.
pub(crate) const DIRECT_STAGGER: Duration = Duration::from_millis(250);
/// Most direct attempts under way at once.
pub(crate) const MAX_DIRECT_ATTEMPTS: usize = 4;
/// How long direct attempts run before the relay is asked for a path. At home
/// an address answers well before this, so no relay is opened.
pub(crate) const RELAY_HEAD_START: Duration = Duration::from_millis(500);

pub(crate) type Step<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, LeafSessionError>> + Send + 'a>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Direct,
    Routed,
    Relay,
}

struct Race<'a, C> {
    direct: VecDeque<Step<'a, C>>,
    routed: Option<Step<'a, C>>,
    relay: Option<Step<'a, C>>,
    running: FuturesUnordered<Pin<Box<dyn Future<Output = Outcome<C>> + Send + 'a>>>,
    direct_running: usize,
    next_direct_at: Instant,
    relay_at: Instant,
    /// Carriers whose handshake finished, first come, first used.
    connected: VecDeque<C>,
    last_error: LeafSessionError,
}

type Outcome<C> = (Path, Result<C, LeafSessionError>);

/// Run `direct` in order and `relay` beside them, and hand each carrier whose
/// handshake finishes to `open` until one becomes a session. `routed` tries
/// the addresses in networks that this device isn't in. It takes the turn after
/// the last of `direct`, and the relay never waits for it, because such an
/// address rarely leads to the computer. The steps do nothing before the race
/// starts them; dropping this future drops them all.
pub(crate) async fn race<'a, C: Send + 'a, T>(
    direct: VecDeque<Step<'a, C>>,
    routed: Option<Step<'a, C>>,
    relay: Option<Step<'a, C>>,
    mut open: impl FnMut(C) -> Step<'a, T>,
) -> Result<T, LeafSessionError> {
    let start = Instant::now();
    let mut race = Race {
        direct,
        routed,
        relay,
        running: FuturesUnordered::new(),
        direct_running: 0,
        next_direct_at: start,
        relay_at: start + RELAY_HEAD_START,
        connected: VecDeque::new(),
        last_error: LeafSessionError::NoCandidates,
    };
    loop {
        if let Some(carrier) = race.connected.pop_front() {
            // The attempts already running go on while this carrier says
            // hello, in case it fails. No new one starts: a slow hello on a
            // good direct path must not open a relay.
            let mut opening = open(carrier);
            let opened = loop {
                tokio::select! {
                    biased;
                    opened = &mut opening => break opened,
                    Some(outcome) = race.running.next() => race.settle(outcome)?,
                }
            };
            match opened {
                Err(error) if may_try_another_path(&error) => {
                    race.last_error = error;
                    race.next_direct_at = Instant::now();
                }
                result => return result,
            }
            continue;
        }
        let next_start = race.start_due();
        if race.running.is_empty() {
            return Err(race.last_error);
        }
        tokio::select! {
            biased;
            Some(outcome) = race.running.next() => race.settle(outcome)?,
            () = sleep_until(next_start.unwrap_or_else(Instant::now)), if next_start.is_some() => {},
        }
    }
}

impl<'a, C: Send + 'a> Race<'a, C> {
    /// Start every attempt that is due, and return when the next one will be.
    fn start_due(&mut self) -> Option<Instant> {
        let now = Instant::now();
        if self.direct_running < MAX_DIRECT_ATTEMPTS && self.next_direct_at <= now {
            if let Some(step) = self.direct.pop_front() {
                self.start(Path::Direct, step);
                self.next_direct_at = now + DIRECT_STAGGER;
            }
        }
        if self.direct.is_empty() && self.next_direct_at <= now {
            if let Some(step) = self.routed.take() {
                self.start(Path::Routed, step);
            }
        }
        let direct_over = self.direct.is_empty() && self.direct_running == 0;
        if direct_over || self.relay_at <= now {
            if let Some(step) = self.relay.take() {
                self.start(Path::Relay, step);
            }
        }
        let next_direct = (!self.direct.is_empty() && self.direct_running < MAX_DIRECT_ATTEMPTS)
            .then_some(self.next_direct_at);
        let routed =
            (self.direct.is_empty() && self.routed.is_some()).then_some(self.next_direct_at);
        let relay = self.relay.is_some().then_some(self.relay_at);
        next_direct.into_iter().chain(routed).chain(relay).min()
    }

    fn start(&mut self, path: Path, step: Step<'a, C>) {
        if path == Path::Direct {
            self.direct_running += 1;
        }
        self.running
            .push(Box::pin(async move { (path, step.await) }));
    }

    /// Record a finished attempt. An error that ends the dial is returned.
    fn settle(&mut self, (path, result): Outcome<C>) -> Result<(), LeafSessionError> {
        if path == Path::Direct {
            self.direct_running -= 1;
        }
        match result {
            Ok(carrier) => self.connected.push_back(carrier),
            Err(error) if ends_the_dial(&error) => return Err(error),
            Err(error) => {
                self.last_error = error;
                if path == Path::Direct {
                    self.next_direct_at = Instant::now();
                }
            }
        }
        Ok(())
    }
}

/// Failures that no other path can get around.
fn ends_the_dial(error: &LeafSessionError) -> bool {
    matches!(
        error,
        LeafSessionError::NotAdmitted
            | LeafSessionError::Coordinator(_)
            | LeafSessionError::Dial(DialError::Noise(TransportError::Provider(_)))
    ) || error.terminal_reason().is_some()
}

/// Failures of a session's start that say the carrier was cut, not that the
/// computer refused us.
fn may_try_another_path(error: &LeafSessionError) -> bool {
    error.terminal_reason().is_none()
        && matches!(
            error,
            LeafSessionError::Hello(
                HelloError::Timeout
                    | HelloError::Transport(
                        TransportError::Io(_) | TransportError::WsClosed { .. }
                    ),
            ) | LeafSessionError::SessionClosed
                | LeafSessionError::Coordinator(
                    CoordinatorError::Send(SessionSendError::Closed)
                        | CoordinatorError::Recovery(ReconcileResult::SessionClosed),
                )
        )
}
