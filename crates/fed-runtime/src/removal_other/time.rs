use std::time::Duration;

use super::RemovalOtherTime;

/// Service time is anchored to the sleep-counting clock for this run, not to
/// wall-clock changes while a request is in flight.
#[derive(Clone, Copy)]
pub(crate) struct ServiceTime {
    base_ms: u64,
    base_tick: Duration,
    last_date: Option<(u64, Duration)>,
}

impl ServiceTime {
    pub(crate) fn new(local_ms: u64, tick: Duration) -> Self {
        Self {
            base_ms: local_ms,
            base_tick: tick,
            last_date: None,
        }
    }

    pub(crate) fn from_stored(stored: RemovalOtherTime, local_ms: u64, tick: Duration) -> Self {
        Self::new(
            local_ms
                .saturating_add_signed(stored.correction_ms)
                .max(stored.service_time_ms),
            tick,
        )
    }

    pub(crate) fn observe_date(
        &mut self,
        date_ms: Option<u64>,
        sent: Duration,
        received: Duration,
    ) {
        if let Some(date_ms) = date_ms {
            self.base_ms = date_ms.saturating_add(1000);
            self.base_tick = sent;
            self.last_date = Some((date_ms, received));
        }
    }

    pub(super) fn mark_at(&self, tick: Duration) -> Option<u64> {
        let (date, received) = self.last_date?;
        Some(if tick >= received {
            date.saturating_add(milliseconds(tick - received))
        } else {
            date.saturating_sub(milliseconds(received - tick))
        })
    }

    pub(super) fn dated_now(&self, tick: Duration) -> Option<u64> {
        self.last_date.map(|_| self.now(tick))
    }

    pub(crate) fn now(&self, tick: Duration) -> u64 {
        self.base_ms
            .saturating_add(milliseconds(tick.saturating_sub(self.base_tick)))
    }

    pub(crate) fn sample(&self, local_ms: u64, tick: Duration) -> RemovalOtherTime {
        let service_time_ms = self.now(tick);
        let delta = i128::from(service_time_ms) - i128::from(local_ms);
        RemovalOtherTime {
            service_time_ms,
            correction_ms: delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64,
        }
    }
}

pub(super) fn milliseconds(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}
