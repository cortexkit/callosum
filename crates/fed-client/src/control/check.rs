//! The app's request to check the account connection now, shared by the
//! handle that asks and the engine that answers.

use std::{sync::Arc, time::Duration};

use fed_core::time::{SleepClock, SystemSleepClock};
use tokio::sync::watch;

use super::{PeerOnline, CONTROL_PING_INTERVAL, CONTROL_PONG_STALENESS};
use crate::LinkCheck;

/// How long the service has to answer the ping of a check.
pub(super) const CHECK_WAIT: Duration = Duration::from_secs(2);
/// A connection that works is never without an answer for longer than one ping
/// interval plus the time allowed for the pong.
pub(super) const ANSWER_STALENESS: Duration =
    CONTROL_PING_INTERVAL.saturating_add(CONTROL_PONG_STALENESS);

#[derive(Clone, Copy)]
struct State {
    /// An authenticated control session is running.
    connected: bool,
    /// The engine is gone.
    ended: bool,
    /// The next attempt must not wait for the backoff.
    dial_now: bool,
    /// Checks asked for and checks answered, so that a caller knows its own.
    wanted: u64,
    settled: u64,
    outcome: LinkCheck,
}

pub(super) struct CheckGate {
    state: watch::Sender<State>,
    pub(super) peers: Arc<PeerOnline>,
    pub(super) clock: Arc<dyn SleepClock>,
}

impl Default for CheckGate {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemSleepClock))
    }
}

impl CheckGate {
    pub(super) fn with_clock(clock: Arc<dyn SleepClock>) -> Self {
        Self {
            state: watch::Sender::new(State {
                connected: false,
                ended: false,
                dial_now: false,
                wanted: 0,
                settled: 0,
                outcome: LinkCheck::Dialing,
            }),
            peers: Arc::default(),
            clock,
        }
    }

    pub(super) fn is_connected(&self) -> bool {
        self.state.borrow().connected
    }

    /// Wait until an authenticated control session is running.
    pub(super) async fn wait_connected(&self) {
        let _ = self
            .state
            .subscribe()
            .wait_for(|state| state.connected)
            .await;
    }

    /// Ask for a check. While one runs, this joins it.
    pub(super) async fn check(&self) -> LinkCheck {
        let mut mine = 0;
        let mut ended = false;
        self.state.send_modify(|state| {
            ended = state.ended;
            if state.connected {
                state.wanted += 1;
                mine = state.wanted;
            } else {
                state.dial_now = true;
            }
        });
        if ended {
            return LinkCheck::Ended;
        }
        if mine == 0 {
            return LinkCheck::Dialing;
        }
        let mut state = self.state.subscribe();
        let settled = state
            .wait_for(|state| state.ended || state.settled >= mine)
            .await;
        settled.map_or(LinkCheck::Ended, |state| {
            if state.settled >= mine {
                state.outcome
            } else {
                LinkCheck::Ended
            }
        })
    }

    /// Wait until an app asks for a check of the running session.
    pub(super) async fn wanted(&self) {
        let _ = self
            .state
            .subscribe()
            .wait_for(|state| state.wanted > state.settled)
            .await;
    }

    /// Wait until an app asks for a connection while there is none.
    pub(super) async fn dial_requested(&self) {
        let _ = self
            .state
            .subscribe()
            .wait_for(|state| state.dial_now)
            .await;
        self.state.send_modify(|state| state.dial_now = false);
    }

    pub(super) fn connected(&self) {
        self.state.send_modify(|state| {
            state.connected = true;
            state.dial_now = false;
        });
    }

    /// Every check asked for so far found the session working.
    pub(super) fn kept(&self) {
        self.settle(LinkCheck::Kept);
    }

    /// The session ended. If a check was open, the next attempt starts at once.
    pub(super) fn disconnected(&self) {
        self.peers.clear();
        self.state.send_modify(|state| {
            state.connected = false;
            if state.wanted > state.settled {
                state.dial_now = true;
            }
        });
        self.settle(LinkCheck::Dialing);
    }

    pub(super) fn ended(&self) {
        self.state.send_modify(|state| state.ended = true);
    }

    fn settle(&self, outcome: LinkCheck) {
        self.state.send_modify(|state| {
            if state.wanted > state.settled {
                state.settled = state.wanted;
                state.outcome = outcome;
            }
        });
    }
}
