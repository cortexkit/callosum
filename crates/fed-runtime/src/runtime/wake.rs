//! What a computer does for its connections when it wakes up.
//!
//! Timers and `Instant` can stand still during sleep. Without this, a connection
//! that died meanwhile would be noticed only when the rest of its silence limit
//! has passed, and a pause between two dials would be waited out.

use fed_core::time::{SleepClock, SystemSleepClock};
use futures_util::FutureExt;

use super::*;

/// The clock on which a session measures how long its peer has been silent.
pub(super) fn sleep_clock() -> Arc<dyn SleepClock> {
    #[cfg(test)]
    if let Some(clock) = TEST_CLOCK.with_borrow(Clone::clone) {
        return clock;
    }
    Arc::new(SystemSleepClock)
}

#[cfg(test)]
thread_local! {
    /// The clock for the sessions that open on this thread.
    static TEST_CLOCK: std::cell::RefCell<Option<Arc<dyn SleepClock>>> =
        const { std::cell::RefCell::new(None) };
}

/// The end of the time in which a person's yes, or the chance to give one, counts.
///
/// Time asleep is part of it: a yes from before a sleep must not hold when the
/// computer wakes up, perhaps in front of somebody else. The timers of this
/// program may stand still during sleep, so whoever uses the yes asks
/// [`Self::passed`] at that moment.
#[derive(Clone)]
pub(crate) struct Deadline {
    /// For the timer that ends the waiting. It can fire later than the time is
    /// over, never earlier.
    pub(crate) timer: tokio::time::Instant,
    clock: Arc<dyn SleepClock>,
    over_at: Duration,
}

impl Deadline {
    pub(crate) fn after(limit: Duration) -> Self {
        let clock = sleep_clock();
        Self {
            timer: tokio::time::Instant::now() + limit,
            over_at: clock.now() + limit,
            clock,
        }
    }

    pub(crate) fn passed(&self) -> bool {
        tokio::time::Instant::now() >= self.timer || self.clock.now() >= self.over_at
    }
}

/// A clock that a test turns. Until it is dropped, sessions and deadlines that
/// begin on this thread use it.
#[cfg(test)]
pub(crate) struct TurnedClock(Arc<Turned>);

#[cfg(test)]
struct Turned(AtomicU64);

#[cfg(test)]
impl SleepClock for Turned {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
impl TurnedClock {
    pub(crate) fn new() -> Self {
        let clock = Arc::new(Turned(AtomicU64::new(1_000)));
        TEST_CLOCK.set(Some(clock.clone()));
        Self(clock)
    }

    /// The computer sleeps: only this clock goes on.
    pub(crate) fn sleep(&self, seconds: u64) {
        self.0 .0.fetch_add(seconds, Ordering::SeqCst);
    }
}

#[cfg(test)]
impl Drop for TurnedClock {
    fn drop(&mut self) {
        TEST_CLOCK.set(None);
    }
}

impl RendezvousRuntime {
    /// At every wake, check the connection to the account service once, tell each
    /// peer's manager, and end the questions whose time ran out during the sleep.
    /// `wakes` is the signal of [`crate::wake`].
    pub fn spawn_wake_checks(
        self: &Arc<Self>,
        mut wakes: watch::Receiver<Duration>,
    ) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = runtime.shared.shutdown.cancelled() => return,
                    () = crate::wake::woke(&mut wakes) => {
                        runtime.check_connections();
                        if let Some(presence) = runtime.shared.dispatch.presence() {
                            presence.look_at_clock();
                        }
                        runtime.router.inner.cpair.look_at_clock();
                    }
                }
            }
        })
    }

    fn check_connections(&self) {
        // First, so that a dialer's request for a relay finds the check already
        // waiting and doesn't count on a dead connection.
        if let Some(control) = &self.shared.relay_control {
            // The first poll makes the request, and the control client acts on
            // it by itself. Nobody here needs the answer.
            let _ = control.check_now().now_or_never();
        }
        let peers: Vec<_> = crate::lock_poison::lock(&self.peers)
            .values()
            .map(|entry| entry.control.clone())
            .collect();
        for peer in peers {
            // A manager with a full queue must still hear it, because nothing
            // else would make it look at its session. It mustn't hold up the
            // other ones.
            tokio::spawn(async move { peer.send(PeerControl::Woke).await });
        }
    }
}

/// How long the peer of a session may be silent.
pub(super) fn silence_limit(session: &NegotiatedSession) -> Duration {
    Duration::from_millis(session.peer_keepalive_interval_ms).saturating_mul(3)
}

impl ActivePeerSession {
    /// End the session if the peer was silent for longer than it may be, time
    /// asleep included. The peer hasn't heard this computer during that time
    /// either and has given the session up.
    pub(super) fn close_if_silent(&self) {
        if self.last_heard.age() > silence_limit(&self.negotiated) {
            self.handle.close_stale();
        }
    }
}
