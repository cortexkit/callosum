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

/// Render decimal Unix milliseconds as UTC to the minute for approval cards and
/// computer notices. Invalid input is shown unchanged, never used as a clock or
/// an admission decision.
pub fn card_time_utc(raw: &str) -> String {
    let Ok(ms) = raw.parse::<u64>() else {
        return raw.to_owned();
    };
    // Shift to a March-based calendar so leap days end the year, then split
    // complete 400-year Gregorian eras from the remaining year/month/day.
    let days = (ms / 86_400_000) as i64 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = march_month + if march_month < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let hour = ms / 3_600_000 % 24;
    let minute = ms / 60_000 % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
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
