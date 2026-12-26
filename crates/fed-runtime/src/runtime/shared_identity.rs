//! Whether another computer uses this computer's identity.
//!
//! The account service keeps one connection for each key and closes the older one
//! when a newer one signs in. Two computers with one key, for example after the
//! home folder was copied to a new computer, therefore push each other off for as
//! long as both run. Nothing else shows it: each of them connects again and works
//! in between, so a person sees two computers that come and go.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use fed_core::time::SleepClock;

/// How long one closed connection counts. A single one can be this computer's own
/// former connection after the network was lost, so it takes two in this time.
const COUNTS_FOR: Duration = Duration::from_secs(60 * 60);

/// The connections that the service closed because of a newer one with the same key.
pub(super) struct SharedIdentity {
    clock: Arc<dyn SleepClock>,
    closed: Mutex<Closed>,
}

#[derive(Default)]
struct Closed {
    last: Option<Duration>,
    /// Whether the one before the last came at most [`COUNTS_FOR`] earlier.
    twice: bool,
}

impl Closed {
    fn counts(&self, now: Duration) -> bool {
        self.last
            .is_some_and(|last| now.saturating_sub(last) < COUNTS_FOR)
    }
}

impl SharedIdentity {
    pub(super) fn new(clock: Arc<dyn SleepClock>) -> Self {
        Self {
            clock,
            closed: Mutex::default(),
        }
    }

    pub(super) fn connection_superseded(&self) {
        let now = self.clock.now();
        let mut closed = crate::lock_poison::lock(&self.closed);
        closed.twice = closed.counts(now);
        closed.last = Some(now);
    }

    pub(super) fn in_use_elsewhere(&self) -> bool {
        let closed = crate::lock_poison::lock(&self.closed);
        closed.twice && closed.counts(self.clock.now())
    }
}
