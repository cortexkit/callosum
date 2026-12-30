//! Wall-clock timestamps shared by persistence and management callers, and the
//! clock that keeps running while the device sleeps.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;

/// Coalesce logs during a persistent failure without changing the retry clock.
#[derive(Debug, Default)]
pub struct FailureLogThrottle {
    last_reported: Option<Instant>,
    unreported: u64,
}

impl FailureLogThrottle {
    /// `Some(0)` reports the first failure. A later report counts the new
    /// failures, including the current one, since the last report.
    pub fn failed(&mut self, now: Instant) -> Option<u64> {
        let Some(last) = self.last_reported else {
            self.last_reported = Some(now);
            return Some(0);
        };
        self.unreported = self.unreported.saturating_add(1);
        if now.duration_since(last) < Duration::from_secs(600) {
            return None;
        }
        self.last_reported = Some(now);
        Some(std::mem::take(&mut self.unreported))
    }

    /// End a failure run and return the count not yet reported in a log line.
    pub fn recovered(&mut self) -> Option<u64> {
        self.last_reported.take()?;
        Some(std::mem::take(&mut self.unreported))
    }
}

/// A monotonic clock that goes on while the device sleeps.
///
/// The standard library's `Instant`, and Tokio's with it, stands still while
/// an Android phone, an iPhone or a Mac sleeps. Time measured with it can't
/// tell that a connection has been silent for hours.
pub trait SleepClock: Send + Sync {
    /// Time since a fixed point in the past, the same point for every call.
    fn now(&self) -> Duration;
}

/// The operating system's sleep-counting clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSleepClock;

impl SleepClock for SystemSleepClock {
    fn now(&self) -> Duration {
        #[cfg(unix)]
        {
            // On Apple systems and the other Unixes `CLOCK_MONOTONIC` counts
            // sleep. On Linux and Android only `CLOCK_BOOTTIME` does.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            const CLOCK: rustix::time::ClockId = rustix::time::ClockId::Boottime;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            const CLOCK: rustix::time::ClockId = rustix::time::ClockId::Monotonic;
            let now = rustix::time::clock_gettime(CLOCK);
            Duration::new(
                u64::try_from(now.tv_sec).unwrap_or(0),
                u32::try_from(now.tv_nsec).unwrap_or(0),
            )
        }
        #[cfg(not(unix))]
        {
            // On Windows `Instant` counts sleep.
            static START: std::sync::LazyLock<std::time::Instant> =
                std::sync::LazyLock::new(std::time::Instant::now);
            START.elapsed()
        }
    }
}

/// When a peer was last heard, on a clock that counts sleep.
pub struct LastHeard {
    clock: Arc<dyn SleepClock>,
    at_ms: AtomicU64,
    heard: AtomicBool,
}

impl LastHeard {
    /// Start measuring, with the peer heard just now.
    pub fn new(clock: Arc<dyn SleepClock>) -> Self {
        let at_ms = AtomicU64::new(milliseconds(clock.now()));
        Self {
            clock,
            at_ms,
            heard: AtomicBool::new(false),
        }
    }

    /// Record that the peer was heard just now.
    pub fn touch(&self) {
        self.at_ms
            .store(milliseconds(self.clock.now()), Ordering::Relaxed);
        self.heard.store(true, Ordering::Relaxed);
    }

    /// Whether the peer was heard at all since [`Self::new`].
    pub fn was_heard(&self) -> bool {
        self.heard.load(Ordering::Relaxed)
    }

    /// Time since the peer was last heard, sleep included.
    pub fn age(&self) -> Duration {
        let now = milliseconds(self.clock.now());
        Duration::from_millis(now.saturating_sub(self.at_ms.load(Ordering::Relaxed)))
    }
}

/// Unix milliseconds, or zero when the wall clock precedes the epoch.
/// Saturation avoids wrapping timestamps even beyond 584 million years after 1970.
pub fn now_ms() -> u64 {
    milliseconds_since_epoch(SystemTime::now())
}

/// Today's UTC date for a local backup name.
pub fn utc_date() -> String {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    der::DateTime::from_unix_duration(since_epoch)
        .map(|date| format!("{:04}-{:02}-{:02}", date.year(), date.month(), date.day()))
        .unwrap_or_else(|_| "1970-01-01".into())
}

fn milliseconds_since_epoch(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, milliseconds)
}

/// Unix milliseconds of an HTTP `Date` header (`Tue, 22 Dec 2026 19:44:00 GMT`), or `None`
/// for any other form. It says what the sender's clock read, so the time left until one of
/// the sender's own deadlines can be known without trusting this device's clock.
pub fn http_date_ms(value: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut parts = value.split_once(", ")?.1.split(' ');
    let mut next = || parts.next();
    let day = next()?.parse().ok()?;
    let month = next()?;
    let month = MONTHS.iter().position(|name| *name == month)?;
    let year = next()?.parse().ok()?;
    let mut clock = next()?.splitn(3, ':').map(|part| part.parse().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if next() != Some("GMT") || next().is_some() {
        return None;
    }
    der::DateTime::new(
        year,
        u8::try_from(month + 1).ok()?,
        day,
        hour,
        minute,
        second,
    )
    .ok()
    .map(|date| milliseconds(date.unix_duration()))
}

fn milliseconds(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// Unix milliseconds encoded in the first 48 bits of a canonical uppercase ULID
/// (`[0-7][0-9A-HJKMNP-TV-Z]{25}`), or `None` for any other string. A ULID minted
/// by the account service, such as `enrollment_id`, carries its creation time in
/// its leading ten characters, independent of any local clock.
pub fn ulid_time_ms(value: &str) -> Option<u64> {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let bytes = value.as_bytes();
    if bytes.len() != 26 || !matches!(bytes[0], b'0'..=b'7') {
        return None;
    }
    if !bytes.iter().all(|byte| ALPHABET.contains(byte)) {
        return None;
    }
    let mut ms = 0_u64;
    for byte in &bytes[..10] {
        let digit = ALPHABET.iter().position(|candidate| candidate == byte)? as u64;
        ms = (ms << 5) | digit;
    }
    Some(ms)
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
    fn http_date_reads_the_one_current_form() {
        assert_eq!(
            http_date_ms("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777_000)
        );
        assert_eq!(
            http_date_ms("Thu, 29 Feb 2024 23:59:59 GMT"),
            Some(1_709_251_199_000)
        );
        for other in [
            "",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 CET",
            "Sun, 06 Nov 1994 08:49 GMT",
            "Sun, 31 Feb 2024 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT again",
        ] {
            assert_eq!(http_date_ms(other), None, "{other}");
        }
    }

    #[test]
    fn ulid_time_reads_the_48_bit_timestamp_of_canonical_ulids_only() {
        assert_eq!(
            ulid_time_ms("01ARZ3NDEKTSV4RRFFQ69G5FAX"),
            Some(1_469_922_850_259)
        );
        assert_eq!(ulid_time_ms("00000000000000000000000000"), Some(0));
        assert_eq!(
            ulid_time_ms("01M8H8T5EJ0000000000000000"),
            Some(1_795_876_001_234)
        );
        assert_eq!(
            ulid_time_ms("7ZZZZZZZZZ0000000000000000"),
            Some((1_u64 << 48) - 1)
        );

        for invalid in [
            "",
            "01ARZ3NDEKTSV4RRFFQ69G5FA",   // 25 characters
            "01ARZ3NDEKTSV4RRFFQ69G5FAXX", // 27 characters
            "01arz3ndektsv4rrffq69g5fax",  // lowercase
            "81ARZ3NDEKTSV4RRFFQ69G5FAX",  // first character above 7
            "91ARZ3NDEKTSV4RRFFQ69G5FAX",
            "ZZZZZZZZZZZZZZZZZZZZZZZZZZ",
            "01ARZ3NDEKTSV4RRFFQ69G5FAI", // I is not Crockford base32
            "01ARZ3NDEKTSV4RRFFQ69G5FAL", // L
            "01ARZ3NDEKTSV4RRFFQ69G5FAO", // O
            "01ARZ3NDEKTSV4RRFFQ69G5FAU", // U
            "01IRZ3NDEKTSV4RRFFQ69G5FAX", // I in the timestamp part
            "01ARZ3NDEKT-V4RRFFQ69G5FAX", // separator
            "01ARZ3NDEKTSV4RRFFQ69G5FA ", // trailing space
            "000000000000000000000000é",  // 26 bytes, non-ASCII
        ] {
            assert_eq!(ulid_time_ms(invalid), None, "{invalid:?}");
        }
    }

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
    fn persistent_failure_logs_a_first_failure_counts_and_recovery() {
        let now = Instant::now();
        let at = |seconds| now + Duration::from_secs(seconds);
        let mut throttle = FailureLogThrottle::default();
        assert_eq!(throttle.failed(now), Some(0));
        assert_eq!(throttle.failed(at(1)), None);
        assert_eq!(throttle.failed(at(599)), None);
        assert_eq!(throttle.failed(at(600)), Some(3));
        assert_eq!(throttle.failed(at(610)), None);
        assert_eq!(throttle.recovered(), Some(1));
        assert_eq!(throttle.recovered(), None);
        assert_eq!(throttle.failed(at(611)), Some(0));
    }

    #[test]
    fn last_heard_measures_age_on_the_sleep_counting_clock() {
        struct Hand(AtomicU64);
        impl SleepClock for Hand {
            fn now(&self) -> Duration {
                Duration::from_secs(self.0.load(Ordering::Relaxed))
            }
        }
        let clock = Arc::new(Hand(AtomicU64::new(50)));
        let heard = LastHeard::new(clock.clone());
        assert_eq!(heard.age(), Duration::ZERO);
        clock.0.store(3_650, Ordering::Relaxed);
        assert_eq!(heard.age(), Duration::from_secs(3_600));
        heard.touch();
        assert_eq!(heard.age(), Duration::ZERO);
    }

    #[test]
    fn the_system_sleep_clock_moves_forward() {
        let first = SystemSleepClock.now();
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_millis(5) {
            std::hint::spin_loop();
        }
        assert!(SystemSleepClock.now() >= first + Duration::from_millis(4));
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
