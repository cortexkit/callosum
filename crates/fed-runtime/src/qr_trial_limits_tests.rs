// The in-memory failed-trial limiter: how sources are keyed, that only a
// recorded failure (not the check before a trial) creates an entry, and that
// the first trial check reserves enough space for every tracked source.
use super::*;
use std::net::Ipv4Addr;

fn source(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn ipv6_addresses_in_one_64_share_a_failed_trial_count() {
    let limits = TrialLimits::default();
    for host in 1..=SOURCE_FAILED_TRIALS {
        limits.allowed(source(&format!("2001:db8:0:1::{host:x}")), true);
    }
    assert!(
        !limits.allowed(source("2001:db8:0:1::ffff"), false),
        "a fresh address in the same /64 inherits its failures"
    );
    assert!(
        limits.allowed(source("2001:db8:0:2::1"), false),
        "another /64 has its own count"
    );
    assert!(
        limits.allowed(source("192.0.2.1"), false),
        "IPv4 sources are still keyed by address"
    );
}

/// Every device behind a relay would share the relay's address.
#[test]
fn devices_behind_the_relay_have_their_own_counts() {
    let limits = TrialLimits::default();
    let [one, two] = [7, 8].map(|byte| PublicKey::try_from_bytes([byte; 32]).unwrap());
    for _ in 0..SOURCE_FAILED_TRIALS {
        assert!(limits.allowed(Source::Relay(one), true));
    }
    assert!(!limits.allowed(Source::Relay(one), false));
    assert!(limits.allowed(Source::Relay(two), false));
    // The count of everybody together takes them in.
    let global = limits.failures.lock().unwrap().global.unwrap().1;
    assert_eq!(global, SOURCE_FAILED_TRIALS);
}

#[test]
fn checks_before_a_trial_create_no_source_entries() {
    let limits = TrialLimits::default();
    for n in 0..(TRACKED_TRIAL_SOURCES as u32 + 10) {
        assert!(
            limits.allowed(IpAddr::V4(Ipv4Addr::from(n)), false),
            "a source that never failed is never refused for a full table"
        );
    }
    assert!(limits.failures.lock().unwrap().sources.is_empty());
}

#[test]
fn recording_failures_never_grows_the_source_table() {
    let limits = TrialLimits::default();
    assert_eq!(limits.failures.lock().unwrap().sources.capacity(), 0);
    assert!(limits.allowed(IpAddr::V4(Ipv4Addr::LOCALHOST), false));
    let capacity = limits.failures.lock().unwrap().sources.capacity();
    assert!(capacity >= TRACKED_TRIAL_SOURCES);
    for n in 0..TRACKED_TRIAL_SOURCES as u32 {
        limits.allowed(IpAddr::V4(Ipv4Addr::from(n)), true);
    }
    let failures = limits.failures.lock().unwrap();
    assert_eq!(failures.sources.len(), TRACKED_TRIAL_SOURCES);
    assert_eq!(
        failures.sources.capacity(),
        capacity,
        "a first failure must never be the insert that reallocates the table"
    );
}
