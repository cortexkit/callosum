//! The source table sits behind one mutex that the accept loop takes for every
//! accepted connection and every handshake task takes to charge msg1 tokens.
//! These tests pin how much work a connection from a new source does under
//! that lock: a flood of fresh addresses must not turn each accept into a
//! scan of the whole table.
//!
//! Work is counted as table entries visited by `Table::evict_stateless`, the
//! only production code that walks the whole table, through a test-only
//! counter, so the bounds hold on any machine. The tests that spray also
//! print the wall time of each spray, visible with `--nocapture`.
//!
//! The tests run on tokio's paused clock, so the refill interval passes only
//! when a test advances it.

use super::*;
use crate::runtime::{
    LISTENER_SOURCE_HALF_OPEN_CAP, MSG1_RATE_BURST, MSG1_RATE_PER_MINUTE, MSG1_SOURCE_TABLE_CAP,
};
use std::net::Ipv4Addr;

fn production_limits() -> SourceLimits {
    SourceLimits::new(
        LISTENER_SOURCE_HALF_OPEN_CAP,
        MSG1_RATE_PER_MINUTE,
        MSG1_RATE_BURST,
        MSG1_SOURCE_TABLE_CAP,
    )
}

/// The production refill interval: one msg1 token per this long.
fn refill_interval() -> Duration {
    Duration::from_secs(60) / MSG1_RATE_PER_MINUTE
}

fn ipv4_source(n: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n))
}

/// The `n`th /64 inside the /48 `2001:db8:<site>::/48`.
fn ipv6_source(site: u16, n: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, site, n, 0, 0, 0, 1))
}

/// Track `source` with one msg1 token spent and nothing half-open, so the
/// entry carries state until its bucket refills.
fn spend_one_token(limits: &SourceLimits, source: IpAddr, now: Instant) {
    let slot = limits
        .try_open(source, now)
        .expect("a source below every cap is admitted");
    assert!(slot.charge_msg1(now), "a fresh source has a full burst");
}

/// Offer `sources` at `now`, expecting every one to be refused. Returns the
/// entries visited under the lock while doing so.
fn spray_refused(
    limits: &SourceLimits,
    sources: impl Iterator<Item = IpAddr>,
    now: Instant,
) -> u64 {
    let before = limits.entry_visits();
    let started = std::time::Instant::now();
    let mut offered = 0u32;
    for source in sources {
        assert!(
            limits.try_open(source, now).is_none(),
            "{source} is refused while the table holds only stateful entries"
        );
        offered += 1;
    }
    let visits = limits.entry_visits() - before;
    eprintln!(
        "{offered} refused new sources against {} tracked: {visits} entries visited, {:?}",
        limits.tracked_sources(),
        started.elapsed()
    );
    visits
}

/// A full table of sources that all still carry state refuses every new
/// source. Looking for a stateless entry to forget visits the whole table,
/// so the table is swept at most once per refill interval however many new
/// sources arrive; here no entry could be forgotten sooner anyway, since each
/// has a spent token. Once the interval passes, the sweep runs again and
/// forgets them all.
#[tokio::test(start_paused = true)]
async fn full_table_is_swept_at_most_once_per_refill_interval() {
    let limits = production_limits();
    let cap = MSG1_SOURCE_TABLE_CAP as u32;
    let start = Instant::now();
    for n in 0..cap {
        spend_one_token(&limits, ipv4_source(n), start);
    }
    assert_eq!(limits.tracked_sources(), MSG1_SOURCE_TABLE_CAP);

    let newcomers = |from: u32| (from..from + 1000).map(ipv4_source);
    let at_start = spray_refused(&limits, newcomers(cap), start);
    let just_before_refill = start + refill_interval() - Duration::from_millis(1);
    let later = spray_refused(&limits, newcomers(cap + 1000), just_before_refill);
    assert!(
        at_start + later <= MSG1_SOURCE_TABLE_CAP as u64,
        "2000 new sources within one refill interval visited {} entries; \
         one sweep of the table visits {MSG1_SOURCE_TABLE_CAP}",
        at_start + later
    );

    // One interval after the table filled, every spent token has refilled,
    // so the next new source triggers a sweep that forgets them all.
    let refilled = start + refill_interval();
    assert!(
        limits.try_open(ipv4_source(cap + 2000), refilled).is_some(),
        "a new source is admitted once a refill interval has passed"
    );
    assert_eq!(limits.tracked_sources(), 1);
}

/// The other side of the sweep's rate limit: an entry freed just after a
/// sweep can still be refused to a new source until the next sweep, but no
/// longer than one refill interval after it was freed.
#[tokio::test(start_paused = true)]
async fn freed_entry_is_reclaimed_within_one_refill_interval() {
    let limits = production_limits();
    let cap = MSG1_SOURCE_TABLE_CAP as u32;
    let start = Instant::now();
    // Source 0 holds a connection with an unspent bucket; every other
    // source spends its whole burst, so it stays stateful for longer than
    // this test runs.
    let held = limits.try_open(ipv4_source(0), start).unwrap();
    for n in 1..cap {
        let slot = limits.try_open(ipv4_source(n), start).unwrap();
        for _ in 0..MSG1_RATE_BURST {
            assert!(slot.charge_msg1(start));
        }
    }
    let newcomer = ipv4_source(cap);

    // A refused new source sweeps the table just before source 0's
    // connection ends, leaving it forgettable straight after a sweep.
    let freed_at = start + Duration::from_secs(1);
    assert!(limits.try_open(newcomer, freed_at).is_none());
    drop(held);

    assert!(
        limits
            .try_open(
                newcomer,
                freed_at + refill_interval() - Duration::from_millis(1)
            )
            .is_none(),
        "the table is not swept again within one refill interval"
    );
    let _admitted = limits
        .try_open(newcomer, freed_at + refill_interval())
        .expect("a freed entry is reclaimed one refill interval after it was freed");
    assert_eq!(limits.tracked_sources(), MSG1_SOURCE_TABLE_CAP);
    assert!(
        limits
            .try_open(ipv4_source(cap + 1), freed_at + refill_interval())
            .is_none(),
        "only the freed entry was forgotten"
    );
}

/// A new IPv6 /64 checks its /48's allowance against a per-/48 count kept in
/// step with the table, so admitting below the allowance triggers no sweep,
/// a spray of new /64s from a /48 at its allowance sweeps at most once per
/// refill interval, and the counts always match the tracked entries,
/// including after a sweep forgets some of them.
#[tokio::test(start_paused = true)]
async fn ipv6_allocation_spray_sweeps_at_most_once_and_keeps_counts_exact() {
    let limits = production_limits();
    let start = Instant::now();
    for n in 0..2000 {
        spend_one_token(&limits, ipv4_source(n), start);
    }
    let allowance = IPV6_ALLOCATION_SOURCE_CAP as u16;
    for n in 0..allowance {
        spend_one_token(&limits, ipv6_source(1, n), start);
    }
    let tracked = limits.tracked_sources() as u64;
    assert_eq!(
        limits.entry_visits(),
        0,
        "admitting below every cap visits nothing"
    );

    let before = limits.entry_visits();
    spend_one_token(&limits, ipv6_source(2, 0), start);
    assert_eq!(
        limits.entry_visits() - before,
        0,
        "a new /64 from a /48 below its allowance triggers no sweep"
    );

    let visits = spray_refused(
        &limits,
        (allowance..allowance + 1000).map(|n| ipv6_source(1, n)),
        start,
    );
    assert!(
        visits <= tracked + 1,
        "1000 new /64s from a full /48 visited {visits} entries; one sweep visits {}",
        tracked + 1
    );
    limits.assert_allocation_counts_match_entries();

    // After a refill interval the sweep forgets the /48's idle, refilled
    // /64s, and the count follows, so the /48 has room again.
    let refilled = start + refill_interval();
    assert!(
        limits
            .try_open(ipv6_source(1, allowance), refilled)
            .is_some(),
        "the /48 regains its allowance when its entries are forgotten"
    );
    limits.assert_allocation_counts_match_entries();
}
