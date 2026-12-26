//! Notices that this computer slept.
//!
//! On a Mac and on Linux, `Instant` and Tokio's timers stand still during
//! sleep, so nothing that waits in this program learns that hours have passed.
//! Whoever has something to look after when the computer is back follows the
//! signal of this module.

use std::time::Duration;

use fed_core::time::{now_ms, SleepClock, SystemSleepClock};
use tokio::sync::watch;

/// How often the clocks are read. That is also the longest time between waking
/// up and noticing it.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// A clock that went on by more than this from one look to the next means that
/// the computer slept, or that the program stood still. A busy computer or a
/// corrected clock can cause it, too. Everything that follows the signal is
/// only a check, so that does no harm.
const SLEPT_AFTER: Duration = Duration::from_secs(15);

/// The two clocks at the last look.
struct LastLook {
    /// A clock that goes on during sleep.
    awake_and_asleep: Duration,
    /// Unix milliseconds. Kept as well because a virtual machine that was
    /// paused can come back with only this one corrected.
    wall_ms: u64,
}

impl LastLook {
    /// Look again, and say how long the computer slept since the last look, or
    /// `None` if it didn't.
    fn again(&mut self, awake_and_asleep: Duration, wall_ms: u64) -> Option<Duration> {
        // A wall clock that was set back says nothing.
        let went_on = awake_and_asleep
            .saturating_sub(self.awake_and_asleep)
            .max(Duration::from_millis(wall_ms.saturating_sub(self.wall_ms)));
        *self = Self {
            awake_and_asleep,
            wall_ms,
        };
        (went_on > SLEPT_AFTER).then(|| went_on.saturating_sub(LOOK_EVERY))
    }
}

/// Start the one task of this program that notices sleep. The receiver changes
/// at every wake, and its value is about how long the computer slept. The task
/// ends when nobody follows any more.
pub fn watch_for_sleep() -> watch::Receiver<Duration> {
    let (wakes, receiver) = watch::channel(Duration::ZERO);
    tokio::spawn(async move {
        let clock = SystemSleepClock;
        let mut last = LastLook {
            awake_and_asleep: clock.now(),
            wall_ms: now_ms(),
        };
        loop {
            tokio::select! {
                () = wakes.closed() => return,
                () = tokio::time::sleep(LOOK_EVERY) => {}
            }
            if let Some(slept) = last.again(clock.now(), now_ms()) {
                tracing::info!(target: "wake", slept_ms = slept.as_millis(), "this computer slept");
                wakes.send_replace(slept);
            }
        }
    });
    receiver
}

/// Wait until the computer wakes up the next time. Without a task that notices
/// it, as in most tests, this never returns.
pub async fn woke(wakes: &mut watch::Receiver<Duration>) {
    if wakes.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOON: u64 = 1_800_000_000_000;
    const HOUR: Duration = Duration::from_secs(3_600);

    fn look_after(asleep: Duration, wall_ms: u64) -> Option<Duration> {
        let mut last = LastLook {
            awake_and_asleep: HOUR,
            wall_ms: NOON,
        };
        let slept = last.again(HOUR + asleep, wall_ms);
        // One sleep is reported once.
        let next = (HOUR + asleep + LOOK_EVERY, wall_ms + 5_000);
        assert_eq!(last.again(next.0, next.1), None);
        slept
    }

    #[test]
    fn either_clock_shows_a_sleep_and_a_clock_set_back_shows_none() {
        let secs = Duration::from_secs;
        for (what, went_on, wall_ms, expected) in [
            ("awake", secs(5), NOON + 5_000, None),
            ("a busy moment", secs(15), NOON + 15_000, None),
            ("a sleep", secs(605), NOON + 605_000, Some(secs(600))),
            (
                "the wall clock stood still",
                secs(605),
                NOON,
                Some(secs(600)),
            ),
            (
                "only the wall clock went on",
                secs(5),
                NOON + 605_000,
                Some(secs(600)),
            ),
            ("the wall clock was set back", secs(5), NOON - 605_000, None),
            (
                "a sleep, and the wall clock was set back",
                secs(605),
                NOON - 605_000,
                Some(secs(600)),
            ),
        ] {
            assert_eq!(look_after(went_on, wall_ms), expected, "{what}");
        }
    }
}
