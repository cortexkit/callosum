use std::{future::Future, sync::Arc, time::Duration};

use fed_core::time::SleepClock;

/// The service's own default life of a challenge, for a reply that doesn't say what time it
/// was sent.
const DEFAULT_LIFE: Duration = Duration::from_secs(300);
/// Longer than any challenge lives. A larger difference means that the reply's date isn't
/// from the clock that set the expiry.
const LONGEST_LIFE: Duration = Duration::from_secs(900);
const TICK: Duration = Duration::from_secs(1);

/// How long the person may take, counted from the service's reply.
///
/// The expiry is a time on the service's clock, so the wait is the difference to the reply's
/// own `Date`. This device's wall clock may be wrong and isn't used. The service alone decides
/// whether a challenge is still good; this only ends the wait.
pub(super) struct Patience {
    clock: Arc<dyn SleepClock>,
    replied: Duration,
    life: Duration,
}

impl Patience {
    /// Start the review and signing budget when the challenge arrives, not at confirmation.
    pub(super) fn for_removal(
        clock: &Arc<dyn SleepClock>,
        expires_at_ms: u64,
        date_ms: Option<u64>,
    ) -> Self {
        let life = date_ms.map_or(DEFAULT_LIFE, |date| {
            Duration::from_millis(expires_at_ms.saturating_sub(date)).min(DEFAULT_LIFE)
        });
        Self {
            clock: Arc::clone(clock),
            replied: clock.now(),
            life,
        }
    }

    pub(super) fn require_time(&self) -> Result<(), super::ApprovalError> {
        self.left().map(|_| ()).ok_or(super::ApprovalError::TooLate)
    }

    pub(super) fn new(
        clock: &Arc<dyn SleepClock>,
        expires_at_ms: &str,
        date_ms: Option<u64>,
    ) -> Self {
        let life = expires_at_ms
            .parse::<u64>()
            .ok()
            .zip(date_ms)
            .and_then(|(expires, now)| expires.checked_sub(now))
            .map(Duration::from_millis)
            .filter(|life| !life.is_zero() && *life <= LONGEST_LIFE)
            .unwrap_or(DEFAULT_LIFE);
        Self {
            clock: Arc::clone(clock),
            replied: clock.now(),
            life,
        }
    }

    fn left(&self) -> Option<Duration> {
        let used = self.clock.now().saturating_sub(self.replied);
        self.life.checked_sub(used).filter(|left| !left.is_zero())
    }

    async fn over(&self) {
        // Timers stand still while a phone sleeps, so look at the clock that doesn't again
        // and again.
        while let Some(left) = self.left() {
            tokio::time::sleep(left.min(TICK)).await;
        }
    }

    /// The person's answer, or `None` if the time was over before it came. An answer that
    /// arrives together with the end is thrown away.
    pub(super) async fn ask<T>(&self, answer: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.over() => None,
            answer = answer => self.left().map(|_| answer),
        }
    }
}
