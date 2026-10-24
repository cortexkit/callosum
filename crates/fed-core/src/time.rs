//! Wall-clock timestamps shared by persistence and management callers.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Unix milliseconds, or zero when the wall clock precedes the epoch.
/// Saturation avoids wrapping timestamps even beyond 584 million years after 1970.
pub fn now_ms() -> u64 {
    milliseconds_since_epoch(SystemTime::now())
}

fn milliseconds_since_epoch(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, milliseconds)
}

fn milliseconds(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_saturates_instead_of_wrapping() {
        assert_eq!(milliseconds(Duration::from_secs(u64::MAX)), u64::MAX);
        assert_eq!(milliseconds(Duration::from_millis(u64::MAX)), u64::MAX);
    }

    #[test]
    fn pre_epoch_is_zero() {
        assert_eq!(
            milliseconds_since_epoch(UNIX_EPOCH - Duration::from_millis(1)),
            0
        );
    }

    #[test]
    fn unix_milliseconds_truncate_submillisecond_precision() {
        assert_eq!(milliseconds_since_epoch(UNIX_EPOCH), 0);
        assert_eq!(
            milliseconds_since_epoch(UNIX_EPOCH + Duration::from_micros(1_234_567)),
            1234
        );
        let before = milliseconds_since_epoch(SystemTime::now());
        let now = now_ms();
        let after = milliseconds_since_epoch(SystemTime::now());
        assert!((before..=after).contains(&now));
    }
}
