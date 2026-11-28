//! The device-removal bus rule: failing publishes degrade health once the
//! failure run is 60 s old, and the first success clears it. Time here is the
//! runtime's tokio clock, so these tests pause it and advance it instead of
//! waiting.
use super::*;
use crate::listener_rate::SourceLimits;
use crate::runtime::{
    LISTENER_SOURCE_HALF_OPEN_CAP, MSG1_RATE_BURST, MSG1_RATE_PER_MINUTE, MSG1_SOURCE_TABLE_CAP,
};
use std::net::{IpAddr, Ipv4Addr};

#[tokio::test(start_paused = true)]
async fn bus_unreachable_stays_ok_before_sixty_seconds_of_failures() {
    let health = HealthState::default();
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(30)).await;
    // A failure that keeps failing keeps the run's original start: it must
    // not restart the window on every attempt.
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(
        !health.status().1,
        "59 s of continuous bus failures must stay ok"
    );
    assert!(
        health.snapshot()["bus_unreachable"].is_null(),
        "no reason is reported before the 60 s window closes"
    );
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_degrades_health_at_sixty_seconds() {
    let health = HealthState::default();
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        health.status(),
        (false, true),
        "60 s of continuous bus failures must degrade health without failing it"
    );
    assert_eq!(
        health.snapshot()["bus_unreachable"],
        "bus_unreachable",
        "the degraded health carries the fixed bus reason"
    );
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_clears_on_first_success() {
    let health = HealthState::default();
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(
        health.status().1,
        "the run must be degraded before the success"
    );
    health.note_bus_publish_succeeded();
    assert_eq!(
        health.status(),
        (false, false),
        "the first success clears the failure run at once"
    );
    assert!(
        health.snapshot()["bus_unreachable"].is_null(),
        "the reason clears with the run"
    );
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(
        health.status(),
        (false, false),
        "a cleared run stays clear no matter how much time passes"
    );
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_ignores_idle_time_without_attempts() {
    // No publish was ever attempted (an idle, empty outbox): minutes passing
    // alone must not start a failure run.
    let health = HealthState::default();
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(
        health.status(),
        (false, false),
        "idleness without attempts stays ok"
    );
    assert!(
        health.snapshot()["bus_unreachable"].is_null(),
        "no reason without attempts"
    );
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_failure_after_a_success_restarts_the_window() {
    let health = HealthState::default();
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(30)).await;
    health.note_bus_publish_succeeded();
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(59)).await;
    assert!(
        !health.status().1,
        "a failure after a success restarts the 60 s window from that failure"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        health.status(),
        (false, true),
        "the restarted run degrades 60 s after the post-success failure"
    );
    assert_eq!(
        health.snapshot()["bus_unreachable"],
        "bus_unreachable",
        "the restarted run reports the same fixed reason"
    );
}

/// Lifetime refused-handshake totals survive the per-minute reset: the
/// snapshot keeps every drop while the summary window clears, carries the
/// last-drop time, and health stays ok.
#[tokio::test(start_paused = true)]
async fn inbound_drop_totals_survive_the_minute_reset() {
    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    let health = HealthState::default();
    // Before the listener starts nothing is installed: zeros and null.
    let snapshot = health.snapshot();
    assert_eq!(snapshot["inbound_handshakes_dropped_msg1_rate"], 0);
    assert_eq!(snapshot["inbound_handshakes_dropped_source_half_open"], 0);
    assert_eq!(snapshot["inbound_handshakes_dropped_global_half_open"], 0);
    assert!(
        snapshot["inbound_handshakes_last_drop_unix_ms"].is_null(),
        "no drop yet means a null last-drop time"
    );

    let limits = SourceLimits::new(
        LISTENER_SOURCE_HALF_OPEN_CAP,
        MSG1_RATE_PER_MINUTE,
        MSG1_RATE_BURST,
        MSG1_SOURCE_TABLE_CAP,
    );
    health.set_inbound_source_limits(limits.clone());
    let start = tokio::time::Instant::now();

    // 2 msg1 overdraws from one source, 1 over-cap admission from another.
    let metered = v4(203, 0, 113, 41);
    let slot = limits.try_open(metered, start).unwrap();
    for _ in 0..MSG1_RATE_BURST {
        assert!(slot.charge_msg1(start));
    }
    assert!(!slot.charge_msg1(start));
    assert!(!slot.charge_msg1(start));
    drop(slot);
    let capped = v4(203, 0, 113, 42);
    let held: Vec<_> = (0..LISTENER_SOURCE_HALF_OPEN_CAP)
        .map(|_| limits.try_open(capped, start).unwrap())
        .collect();
    assert!(limits.try_open(capped, start).is_none());
    drop(held);

    let snapshot = health.snapshot();
    assert_eq!(snapshot["inbound_handshakes_dropped_msg1_rate"], 2);
    assert_eq!(snapshot["inbound_handshakes_dropped_source_half_open"], 1);
    assert_eq!(snapshot["inbound_handshakes_dropped_global_half_open"], 0);
    assert!(
        snapshot["inbound_handshakes_last_drop_unix_ms"]
            .as_u64()
            .is_some_and(|ms| ms != 0),
        "the snapshot carries the last-drop time"
    );

    // The per-minute reset (flushed here by a fresh admission after the
    // minute) clears the window but keeps the lifetime totals.
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    let _flushed = limits
        .try_open(v4(203, 0, 113, 43), tokio::time::Instant::now())
        .expect("a fresh source is admitted");
    let snapshot = health.snapshot();
    assert_eq!(snapshot["inbound_handshakes_dropped_msg1_rate"], 2);
    assert_eq!(snapshot["inbound_handshakes_dropped_source_half_open"], 1);
    assert_eq!(snapshot["inbound_handshakes_dropped_global_half_open"], 0);
    assert!(
        !snapshot["inbound_handshakes_last_drop_unix_ms"].is_null(),
        "the last-drop time survives the reset"
    );
    assert_eq!(
        health.status(),
        (false, false),
        "refused-handshake totals never degrade health"
    );
}
