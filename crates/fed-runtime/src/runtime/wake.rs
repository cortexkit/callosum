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
    pub(super) static TEST_CLOCK: std::cell::RefCell<Option<Arc<dyn SleepClock>>> =
        const { std::cell::RefCell::new(None) };
}

impl RendezvousRuntime {
    /// At every wake, check the connection to the account service once, and tell
    /// each peer's manager. `wakes` is the signal of [`crate::wake`].
    pub fn spawn_wake_checks(
        self: &Arc<Self>,
        mut wakes: watch::Receiver<Duration>,
    ) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = runtime.shared.shutdown.cancelled() => return,
                    () = crate::wake::woke(&mut wakes) => runtime.check_connections(),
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

impl ActivePeerSession {
    /// End the session if the peer was silent for longer than it may be, time
    /// asleep included. The peer hasn't heard this computer during that time
    /// either and has given the session up.
    pub(super) fn close_if_silent(&self) {
        let limit =
            Duration::from_millis(self.negotiated.peer_keepalive_interval_ms).saturating_mul(3);
        if self.last_heard.age() > limit {
            self.handle.close_stale();
        }
    }
}
