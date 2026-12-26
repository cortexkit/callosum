//! How a held mapping is renewed: in place, or by deleting it and adding it
//! again on a router that refuses that, which can cut the devices connected
//! through it.

use super::*;
use crate::{rdv_control::test_log::CapturedLog, reachability::OutsideSession};

const HOUR: u32 = 3_600;
const DAY: u32 = 86_400;
const LEARNED: &str = "this router doesn't renew a mapping in place; using a 24-hour lease";
const WAITS: &str = "would cut a device connected from outside";

type Controller = PortMappingController<FakeIgd, FakeEcho, FakeMemory>;

fn minutes(count: u64) -> Duration {
    Duration::from_secs(count * 60)
}

fn mapping_on(router: FakeRouter, now: Instant) -> Controller {
    let fake = FakeIgd {
        router: Some(router),
        ..Default::default()
    };
    controller(fake, [], now)
}

/// The lease of every add request so far, in seconds.
fn leases(mapping: &Controller) -> Vec<u32> {
    let router = scripted_router(mapping);
    let leases = router.add_leases.lock().unwrap();
    leases.iter().map(|(_, lease)| *lease).collect()
}

fn deletes(mapping: &Controller) -> usize {
    scripted_router(mapping).removed.lock().unwrap().len()
}

fn is_listed(mapping: &Controller, external_port: u16) -> bool {
    let router = scripted_router(mapping);
    let listed = router.listed.lock().unwrap();
    listed.iter().any(|row| row.external_port == external_port)
}

fn connect(mapping: &Controller, remote: &str) -> Option<OutsideSession> {
    let sessions = mapping.probe_watch.outside_sessions();
    sessions.enter(remote.parse().unwrap())
}

/// Maps on a router that refuses renewals and renews once, so the refusal is
/// learned and a 24-hour lease is held. Returns when that lease began.
async fn learned(now: Instant) -> (Controller, Instant) {
    let mut mapping = mapping_on(FakeRouter::never_renewing([]), now);
    refresh_at(&mut mapping, now).await;
    refresh_at(&mut mapping, now + minutes(30)).await;
    assert_eq!(leases(&mapping), [HOUR, HOUR, DAY]);
    assert_eq!(deletes(&mapping), 1);
    (mapping, now + minutes(30))
}

#[tokio::test(start_paused = true)]
async fn a_router_that_renews_in_place_keeps_the_hour_and_deletes_nothing() {
    let now = Instant::now();
    let mut mapping = mapping_on(FakeRouter::listing([]), now);
    refresh_at(&mut mapping, now).await;
    let _phone = connect(&mapping, "8.8.8.8:50000").expect("a public address counts");
    for (at, adds) in [(29, 1), (30, 2), (59, 2), (60, 3), (90, 4)] {
        refresh_at(&mut mapping, now + minutes(at)).await;
        assert_eq!(leases(&mapping), vec![HOUR; adds], "after {at} minutes");
    }
    assert_eq!(deletes(&mapping), 0);
    assert!(mapping.candidate().is_some());
}

#[tokio::test(start_paused = true)]
async fn a_refused_renewal_leads_to_a_day_long_lease_renewed_after_twelve_hours() {
    let log = CapturedLog::up_to(tracing::Level::DEBUG);
    let _guard = log.start();
    let now = Instant::now();
    let (mut mapping, leased) = learned(now).await;
    let probes = |mapping: &Controller| mapping.echo.probes.lock().unwrap().len();
    assert_eq!(probes(&mapping), 2);

    // The public address and the outside probe keep their 30-minute rhythm.
    for half_hour in 1..24 {
        let update = refresh_at(&mut mapping, leased + minutes(30 * half_hour)).await;
        assert_eq!(update, MappingUpdate::UNCHANGED);
        assert_eq!(probes(&mapping), 2 + half_hour as usize);
    }
    assert_eq!(
        leases(&mapping),
        [HOUR, HOUR, DAY],
        "nothing was renewed yet"
    );

    refresh_at(&mut mapping, leased + minutes(12 * 60)).await;
    assert_eq!(leases(&mapping), [HOUR, HOUR, DAY, DAY, DAY]);
    assert_eq!(deletes(&mapping), 2);
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    let said = log.records();
    let said = said.iter().filter(|line| line.message == LEARNED).count();
    assert_eq!(said, 1);
}

#[tokio::test(start_paused = true)]
async fn a_refused_day_long_lease_falls_back_to_one_hour_at_once() {
    let now = Instant::now();
    let mut router = FakeRouter::never_renewing([]);
    router.refused_leases = vec![DAY];
    let mut mapping = mapping_on(router, now);
    refresh_at(&mut mapping, now).await;
    refresh_at(&mut mapping, now + minutes(30)).await;
    assert_eq!(leases(&mapping), [HOUR, HOUR, DAY, HOUR]);
    assert!(is_listed(&mapping, 7841));
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    refresh_at(&mut mapping, now + minutes(59)).await;
    assert_eq!(deletes(&mapping), 1);
    refresh_at(&mut mapping, now + minutes(60)).await;
    assert_eq!(
        deletes(&mapping),
        2,
        "a one-hour lease is renewed after 30 minutes"
    );
    assert!(is_listed(&mapping, 7841));
}

/// The router applies the 24-hour request, but its answer gets lost. The
/// one-hour request then finds that entry, which must not be given up.
#[tokio::test(start_paused = true)]
async fn a_day_long_lease_with_a_lost_answer_is_kept() {
    let now = Instant::now();
    let mut router = FakeRouter::never_renewing([]);
    router.loses_long_answer = true;
    let mut mapping = mapping_on(router, now);
    refresh_at(&mut mapping, now).await;
    refresh_at(&mut mapping, now + minutes(30)).await;
    assert_eq!(leases(&mapping), [HOUR, HOUR, DAY, HOUR]);
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    assert_eq!(*scripted_router(&mapping).any_port_calls.lock().unwrap(), 0);
    refresh_at(&mut mapping, now + minutes(60)).await;
    assert_eq!(deletes(&mapping), 1, "the entry has a 24-hour lease");
}

#[tokio::test(start_paused = true)]
async fn a_connected_outside_device_postpones_the_delete_until_it_leaves() {
    let log = CapturedLog::up_to(tracing::Level::DEBUG);
    let _guard = log.start();
    let now = Instant::now();
    let mut mapping = mapping_on(FakeRouter::never_renewing([]), now);
    refresh_at(&mut mapping, now).await;
    let phone = connect(&mapping, "8.8.8.8:50000");
    // The first renewal is tried in place, which cuts nothing. After the
    // refusal the router isn't asked again while the device is connected.
    for at in 30..45 {
        refresh_at(&mut mapping, now + minutes(at)).await;
        assert_eq!(leases(&mapping), [HOUR, HOUR]);
        assert_eq!(deletes(&mapping), 0);
        assert!(mapping.candidate().is_some());
    }
    drop(phone);
    refresh_at(&mut mapping, now + minutes(45)).await;
    assert_eq!(leases(&mapping), [HOUR, HOUR, HOUR, DAY]);
    assert_eq!(deletes(&mapping), 1);

    // Now the router is known: no request at all while a device is connected.
    let leased = now + minutes(45);
    let phone = connect(&mapping, "[::ffff:8.8.8.8]:50000");
    for at in 0..5 {
        refresh_at(&mut mapping, leased + minutes(12 * 60 + at)).await;
        assert_eq!(leases(&mapping).len(), 4);
    }
    drop(phone);
    refresh_at(&mut mapping, leased + minutes(12 * 60 + 5)).await;
    assert_eq!(leases(&mapping)[4..], [DAY, DAY]);
    assert_eq!(deletes(&mapping), 2);
    let said = log.records();
    let waits = said.iter().filter(|line| line.message.contains(WAITS));
    assert_eq!(waits.count(), 2, "one line per postponed renewal");
}

#[tokio::test(start_paused = true)]
async fn a_connected_device_cannot_postpone_the_delete_past_the_limit() {
    let now = Instant::now();
    let mut mapping = mapping_on(FakeRouter::never_renewing([]), now);
    refresh_at(&mut mapping, now).await;
    let _phone = connect(&mapping, "8.8.8.8:50000");
    refresh_at(&mut mapping, now + minutes(30)).await;
    refresh_at(&mut mapping, now + minutes(49)).await;
    assert_eq!(deletes(&mapping), 0);
    let leased = now + minutes(50);
    refresh_at(&mut mapping, leased).await;
    assert_eq!(
        deletes(&mapping),
        1,
        "ten minutes before a one-hour lease ends"
    );

    refresh_at(&mut mapping, leased + minutes(12 * 60)).await;
    refresh_at(&mut mapping, leased + minutes(23 * 60 + 29)).await;
    assert_eq!(deletes(&mapping), 1);
    refresh_at(&mut mapping, leased + minutes(23 * 60 + 30)).await;
    assert_eq!(
        deletes(&mapping),
        2,
        "half an hour before a day-long lease ends"
    );
    assert!(is_listed(&mapping, 7841));
}

/// The router fails to answer one renewal. The lease has half an hour left, so
/// the port stays, and with it every device connected through it. While one is
/// connected, no other port is asked for either, because a move cuts it as well.
#[tokio::test(start_paused = true)]
async fn one_failed_renewal_keeps_the_mapping_and_is_repeated() {
    for connected in [false, true] {
        let now = Instant::now();
        let mut router = FakeRouter::listing([]);
        *router.add_results.lock().unwrap() = VecDeque::from([Ok(()), no_answer()]);
        if !connected {
            router.any_port_result = Err("timed out".into());
        }
        let mut mapping = mapping_on(router, now);
        refresh_at(&mut mapping, now).await;
        let _phone = connected.then(|| connect(&mapping, "8.8.8.8:50000").unwrap());
        // Half a minute after the failure the renewal is tried again.
        let retry = minutes(30) + Duration::from_secs(30);
        for (at, adds) in [
            (minutes(30), 2),
            (retry - Duration::from_secs(1), 2),
            (retry, 3),
            (minutes(59), 3),
        ] {
            let update = refresh_at(&mut mapping, now + at).await;
            assert_eq!(update, MappingUpdate::UNCHANGED, "{connected} {at:?}");
            assert_eq!(leases(&mapping), vec![HOUR; adds], "{connected} {at:?}");
            assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
        }
        assert_eq!(
            *scripted_router(&mapping).any_port_calls.lock().unwrap(),
            u32::from(!connected)
        );
        assert!(mapping.client.released.is_empty(), "{connected}");
        assert_eq!(deletes(&mapping), 0, "{connected}");
    }
}

/// A router that never renews again: the tries grow apart, the last one comes
/// ten minutes before the lease ends, and only then is the mapping given up.
#[tokio::test(start_paused = true)]
async fn a_renewal_that_keeps_failing_gives_the_mapping_up_shortly_before_its_end() {
    let now = Instant::now();
    let mut router = FakeRouter::listing([]);
    *router.add_results.lock().unwrap() = std::iter::once(Ok(()))
        .chain(std::iter::repeat_with(no_answer).take(20))
        .collect();
    router.any_port_result = Err("timed out".into());
    let mut mapping = mapping_on(router, now);
    refresh_at(&mut mapping, now).await;
    let mut tried = Vec::new();
    for half_minute in 60..100 {
        let before = leases(&mapping).len();
        let update = refresh_at(&mut mapping, now + Duration::from_secs(30 * half_minute)).await;
        assert!(!update.withdraw_immediately, "{half_minute}");
        assert!(mapping.candidate().is_some(), "{half_minute}");
        if leases(&mapping).len() > before {
            tried.push(half_minute);
        }
    }
    assert_eq!(tried, [60, 61, 63, 67, 75, 91], "in half minutes");
    let update = refresh_at(&mut mapping, now + LAST_RENEWAL_AFTER).await;
    assert!(update.withdraw_immediately);
    assert!(mapping.candidate().is_none());
    assert!(matches!(mapping.state(), MappingState::Lost { .. }));
}

/// The try to renew deletes our entry and leaves nothing in its place, although the
/// lease still runs: the router refuses to renew in place and then every new entry,
/// or it accepts the renewal and doesn't list it. The port is closed, so its address
/// goes at once, and the port is mapped again half a minute later.
#[tokio::test(start_paused = true)]
async fn a_renewal_that_deleted_the_entry_withdraws_the_address_at_once() {
    for refused in [true, false] {
        let now = Instant::now();
        let router = if refused {
            FakeRouter::never_renewing([])
        } else {
            FakeRouter::listing([])
        };
        let mut mapping = mapping_on(router, now);
        refresh_at(&mut mapping, now).await;
        assert!(mapping.candidate().is_some());
        let router = mapping.client.router.as_mut().unwrap();
        if refused {
            router.refused_leases = vec![HOUR, DAY];
            router.any_port_result = Err("no port is free".into());
        } else {
            router.unlisted_adds = true;
            router.listed.lock().unwrap().clear();
        }
        let update = refresh_at(&mut mapping, now + minutes(30)).await;
        assert!(update.withdraw_immediately, "{refused}");
        assert!(mapping.candidate().is_none(), "{refused}");
        assert_eq!(deletes(&mapping), 1, "{refused}");
        assert!(!is_listed(&mapping, 7841), "{refused}");

        let router = mapping.client.router.as_mut().unwrap();
        router.refused_leases.clear();
        router.unlisted_adds = false;
        refresh_at(&mut mapping, now + minutes(31)).await;
        assert!(is_listed(&mapping, 7841), "{refused}");
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    }
}

/// A slow router opens another port, but its answer comes too late, so nobody knows
/// that port. The renewal that works later closes it, and leaves the entries of
/// other computers alone.
#[tokio::test(start_paused = true)]
async fn a_renewal_after_a_failed_one_closes_a_port_opened_without_an_answer() {
    let now = Instant::now();
    let mut router = FakeRouter::listing([]);
    *router.add_results.lock().unwrap() = VecDeque::from([Ok(()), no_answer()]);
    router.any_port_result = Err("timed out".into());
    let mut mapping = mapping_on(router, now);
    refresh_at(&mut mapping, now).await;
    refresh_at(&mut mapping, now + minutes(30)).await;
    let router = scripted_router(&mapping);
    router.list_ours(61214, "192.168.3.4:7841".parse().unwrap());
    router.listed.lock().unwrap().push(super::listed(
        2001,
        "192.168.3.77:7841",
        IGD_MAPPING_DESCRIPTION,
    ));
    refresh_at(&mut mapping, now + minutes(31)).await;
    assert_eq!(leases(&mapping), [HOUR, HOUR, HOUR]);
    let removed = scripted_router(&mapping).removed.lock().unwrap().clone();
    assert_eq!(removed, [61214]);
    assert!(is_listed(&mapping, 7841) && is_listed(&mapping, 2001));
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");

    // The next renewal follows no failure, so it cleans nothing up.
    scripted_router(&mapping).list_ours(61214, "192.168.3.4:7841".parse().unwrap());
    refresh_at(&mut mapping, now + minutes(61)).await;
    assert_eq!(leases(&mapping).len(), 4);
    assert_eq!(deletes(&mapping), 1);
}

/// An entry that a router the computer has left still holds.
fn left_on(gateway: u8, external_port: u16, drop_at: Instant) -> MappingDelete<u8> {
    MappingDelete {
        gateway,
        external_port,
        internal_addr: "192.168.3.4:7841".parse().unwrap(),
        drop_at,
    }
}

/// The ports of the entries that still have to be deleted, oldest first.
fn left_ports(mapping: &Controller) -> Vec<u16> {
    let records = mapping.pending_deletes.iter();
    records.map(|record| record.external_port).collect()
}

/// A laptop that has left several networks can't delete its entries there.
/// That neither stops a new mapping nor costs the one in use its renewals, and
/// each record goes when its lease ends.
#[tokio::test(start_paused = true)]
async fn entries_left_on_other_routers_never_cost_the_mapping_in_use() {
    for left in [3, 4] {
        let now = Instant::now();
        let mut mapping = mapping_on(FakeRouter::listing([]), now);
        for index in 0..left {
            let record = left_on(7 + index, 2001 + u16::from(index), now + minutes(60));
            mapping.remember_delete(record);
        }
        for (at, adds) in [(0, 1), (30, 2), (59, 2)] {
            refresh_at(&mut mapping, now + minutes(at)).await;
            assert_eq!(leases(&mapping), vec![HOUR; adds], "{left} after {at}");
            assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
            assert_eq!(left_ports(&mapping).len(), usize::from(left));
        }
        refresh_at(&mut mapping, now + minutes(60)).await;
        assert!(left_ports(&mapping).is_empty(), "{left}");
        assert!(mapping.client.released.is_empty(), "{left}");
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    }
}

/// An old entry on the router in use is deleted while the mapping stays, but
/// not in the pass that renews it: a long list can use up that pass's time.
#[tokio::test(start_paused = true)]
async fn an_old_entry_on_the_router_in_use_goes_between_two_renewals() {
    let now = Instant::now();
    let mut mapping = mapping_on(FakeRouter::listing([]), now);
    refresh_at(&mut mapping, now).await;
    let old = left_on(mapping.client.gateway, 2001, now + minutes(60));
    mapping.remember_delete(old);
    let router = scripted_router(&mapping);
    router.entry_at.lock().unwrap().insert(2001, own_entry());
    refresh_at(&mut mapping, now + minutes(30)).await;
    assert_eq!(leases(&mapping), [HOUR, HOUR]);
    assert_eq!(deletes(&mapping), 0);
    refresh_at(&mut mapping, now + minutes(31)).await;
    let removed = scripted_router(&mapping).removed.lock().unwrap().clone();
    assert_eq!(removed, [2001]);
    assert!(left_ports(&mapping).is_empty());
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
}

/// Refreshes every 30 seconds and returns when old entries were tried to be
/// deleted, in half minutes since `start`.
async fn delete_tries(
    mapping: &mut Controller,
    start: Instant,
    half_minutes: std::ops::RangeInclusive<u64>,
) -> Vec<u64> {
    let mut tries = Vec::new();
    for at in half_minutes {
        let before = mapping.client.released.len();
        refresh_at(mapping, start + Duration::from_secs(30 * at)).await;
        if mapping.client.released.len() > before {
            tries.push(at);
        }
    }
    tries
}

/// A mapping in use on a router that deletes nothing and still holds two old
/// entries of ours. A third one is on the router with the number 2.
async fn mapping_beside_undeletable_entries(now: Instant) -> Controller {
    let mut router = FakeRouter::listing([]);
    router.remove_result = Err("refused".into());
    for port in 2001..=2004 {
        router.entry_at.lock().unwrap().insert(port, own_entry());
    }
    let mut mapping = mapping_on(router, now);
    refresh_at(&mut mapping, now).await;
    let in_use = mapping.client.gateway;
    for (gateway, port) in [(in_use, 2001), (in_use, 2002), (2, 2003)] {
        mapping.remember_delete(left_on(gateway, port, now + minutes(24 * 60)));
    }
    mapping
}

/// Asking for an entry can cost the router its whole list, so a router that
/// doesn't let it go is asked less and less often, down to every 30 minutes.
#[tokio::test(start_paused = true)]
async fn an_entry_that_the_router_keeps_is_asked_for_less_and_less_often() {
    let now = Instant::now();
    let mut mapping = mapping_beside_undeletable_entries(now).await;
    let tries = delete_tries(&mut mapping, now, 1..=190).await;
    assert_eq!(tries, [1, 2, 4, 8, 16, 32, 64, 124, 184]);
    assert_eq!(left_ports(&mapping), [2001, 2002, 2003]);
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
}

/// After 20 minutes the pause has grown to 16. Whatever gives a new reason to
/// try starts it over at 30 seconds.
#[tokio::test(start_paused = true)]
async fn a_new_reason_to_delete_starts_the_growing_pause_over() {
    for (reason, expected) in [
        // The pause runs on, and the pass that ends it deletes one of the two.
        ("one deleted", vec![64, 65, 67]),
        ("new entry", vec![41, 42, 44, 48, 56]),
        // The first pass after waking renews the mapping in use.
        ("wake", vec![42, 43, 45, 49, 57]),
        ("other router", vec![41, 42, 44, 48, 56]),
    ] {
        let now = Instant::now();
        let mut mapping = mapping_beside_undeletable_entries(now).await;
        let tries = delete_tries(&mut mapping, now, 1..=40).await;
        assert_eq!(tries, [1, 2, 4, 8, 16, 32], "{reason}");
        match reason {
            "one deleted" => {
                let router = scripted_router(&mapping);
                router.entry_at.lock().unwrap().remove(&2002);
            }
            "new entry" => {
                let in_use = mapping.client.gateway;
                mapping.remember_delete(left_on(in_use, 2004, now + minutes(24 * 60)));
            }
            "wake" => {
                let awake_and_asleep = minutes(20 + 10).as_millis() as u64;
                let wall_ms = mapping.wall_origin_ms + awake_and_asleep;
                mapping.wall_clock = Arc::new(move || wall_ms);
            }
            _ => {
                // The mapping is lost, and the search finds the other router.
                mapping.client.gateway = 2;
                mapping.held = None;
            }
        }
        let tries = delete_tries(&mut mapping, now, 41..=70).await;
        assert_eq!(tries, expected, "{reason}");
    }
}

/// Without room for another record, the oldest one of another router goes, and
/// only then the oldest one of the router in use.
#[tokio::test(start_paused = true)]
async fn a_full_list_of_deletes_gives_up_the_oldest_of_another_router_first() {
    let now = Instant::now();
    let mut mapping = mapping_on(FakeRouter::listing([]), now);
    let in_use = mapping.client.gateway;
    let end = now + minutes(60);
    for (gateway, port) in [(in_use, 2001), (7, 2002), (in_use, 2003), (8, 2004)] {
        mapping.remember_delete(left_on(gateway, port, end));
    }
    for (port, kept) in [
        (2005, [2001, 2003, 2004, 2005]),
        (2006, [2001, 2003, 2005, 2006]),
        (2007, [2003, 2005, 2006, 2007]),
    ] {
        mapping.remember_delete(left_on(in_use, port, end));
        assert_eq!(left_ports(&mapping), kept);
    }
}

/// The router refuses to delete our entry. The record goes when the router
/// drops the entry by itself, and after a day when it never does.
#[tokio::test(start_paused = true)]
async fn a_failed_delete_is_tried_until_the_lease_has_ended() {
    for lease in [
        GrantedLease::Hour,
        GrantedLease::Day,
        GrantedLease::Permanent,
    ] {
        let now = Instant::now();
        let (mut mapping, leased) = if lease == GrantedLease::Day {
            learned(now).await
        } else {
            let router = FakeRouter::listing([]);
            if lease == GrantedLease::Permanent {
                *router.add_results.lock().unwrap() =
                    VecDeque::from([Err(PreferredPortRefusal::PermanentLeaseOnly("725".into()))]);
            }
            router.entry_at.lock().unwrap().insert(7841, own_entry());
            let mut mapping = mapping_on(router, now);
            refresh_at(&mut mapping, now).await;
            (mapping, now)
        };
        mapping.client.router.as_mut().unwrap().remove_result = Err("refused".into());
        mapping.client.bound_interface = Err("no route to the gateway".into());
        let lost = leased + minutes(1);
        refresh_at(&mut mapping, lost).await;
        let ends = match lease {
            GrantedLease::Hour => leased + minutes(60),
            GrantedLease::Day => leased + minutes(24 * 60),
            GrantedLease::Permanent => lost + minutes(24 * 60),
        };
        refresh_at(&mut mapping, ends - minutes(1)).await;
        assert_eq!(left_ports(&mapping), [7841], "{lease:?}");
        refresh_at(&mut mapping, ends).await;
        assert!(left_ports(&mapping).is_empty(), "{lease:?}");
    }
}

fn no_answer() -> Result<(), PreferredPortRefusal> {
    Err(PreferredPortRefusal::Other("timed out".into()))
}

/// Reading the router's entry can take seconds; a device that connects in that
/// time is not cut off either.
#[tokio::test(start_paused = true)]
async fn a_device_that_connects_during_the_lookup_still_postpones_the_delete() {
    let now = Instant::now();
    let mut mapping = mapping_on(FakeRouter::never_renewing([]), now);
    refresh_at(&mut mapping, now).await;
    let sessions = mapping.probe_watch.outside_sessions().clone();
    let phone = Arc::new(Mutex::new(None));
    let connected = Arc::clone(&phone);
    *scripted_router(&mapping).during_lookup.lock().unwrap() = Some(Box::new(move || {
        *connected.lock().unwrap() = sessions.enter("8.8.8.8:50000".parse().unwrap());
    }));
    refresh_at(&mut mapping, now + minutes(30)).await;
    assert!(phone.lock().unwrap().is_some());
    assert_eq!(deletes(&mapping), 0);
    drop(phone.lock().unwrap().take());
    refresh_at(&mut mapping, now + minutes(31)).await;
    assert_eq!(deletes(&mapping), 1);
}

/// Only connections that come through the mapping matter. A relayed connection
/// never passes the listener, so it can't enter the count at all.
#[tokio::test(start_paused = true)]
async fn a_local_device_postpones_nothing() {
    let now = Instant::now();
    let mut mapping = mapping_on(FakeRouter::never_renewing([]), now);
    refresh_at(&mut mapping, now).await;
    let _local = ["192.168.3.9:50000", "[2a00:1450:4001:81b::200e]:50000"]
        .map(|remote| connect(&mapping, remote));
    refresh_at(&mut mapping, now + minutes(30)).await;
    assert_eq!(deletes(&mapping), 1);
}

#[tokio::test(start_paused = true)]
async fn every_other_reason_deletes_at_once_while_a_device_is_connected() {
    // Shutdown, the setting turned off and the last device removed all end in
    // the controller's shutdown.
    for reason in [
        "shutdown",
        "gateway gone",
        "new local address",
        "unreachable",
    ] {
        let (mut mapping, leased) = learned(Instant::now()).await;
        let _phone = connect(&mapping, "8.8.8.8:50000");
        // The renewal waits already, which must not hold back the rest.
        let waiting = leased + minutes(12 * 60);
        refresh_at(&mut mapping, waiting).await;
        assert!(mapping.held.as_ref().unwrap().waiting);
        assert_eq!(deletes(&mapping), 1);
        let later = waiting + minutes(1);
        match reason {
            "shutdown" => mapping.shutdown().await,
            "gateway gone" => {
                mapping.client.bound_interface = Err("no route to the gateway".into());
                refresh_at(&mut mapping, later).await;
            }
            "new local address" => {
                mapping.refresh(later, &[ip([192, 168, 3, 9])]).await;
            }
            _ => {
                mapping.echo.set_knocks([false]);
                refresh_at(&mut mapping, waiting + minutes(30)).await;
                assert!(matches!(
                    mapping.state(),
                    MappingState::UnreachableFromProbeVantage { .. }
                ));
            }
        }
        assert_eq!(
            mapping.client.released,
            vec![(7841, "192.168.3.4:7841".parse().unwrap())],
            "{reason}: released under the address it was made for"
        );
        assert_eq!(deletes(&mapping), 2, "{reason}");
        assert_eq!(is_listed(&mapping, 7841), reason == "new local address");
    }
}

/// A changed local address on the same router: the day-long entry for the old
/// address is gone before the new one is asked for.
#[tokio::test(start_paused = true)]
async fn a_new_local_address_leaves_no_day_long_entry_behind() {
    let (mut mapping, leased) = learned(Instant::now()).await;
    mapping
        .refresh(leased + minutes(60), &[ip([192, 168, 3, 9])])
        .await;
    let listed = scripted_router(&mapping).listed.lock().unwrap().clone();
    assert_eq!(
        listed,
        [listed_as("192.168.3.9:7841")],
        "only the entry for the new address may remain"
    );
    assert_eq!(
        leases(&mapping).last(),
        Some(&DAY),
        "it is still the same router"
    );
}

fn listed_as(internal: &str) -> ListedTcpEntry {
    super::listed(7841, internal, IGD_MAPPING_DESCRIPTION)
}

#[tokio::test(start_paused = true)]
async fn another_gateway_or_network_starts_with_one_hour_again() {
    for (change, lease) in [
        ("same router", DAY),
        ("other gateway", HOUR),
        ("other subnet", HOUR),
        ("other WAN address", HOUR),
    ] {
        let (mut mapping, leased) = learned(Instant::now()).await;
        // The mapping vanishes, so the controller discovers and maps again.
        scripted_router(&mapping).listed.lock().unwrap().clear();
        match change {
            "other gateway" => mapping.client.gateway = 2,
            "other subnet" => {
                mapping.client.bound_interface = Ok(BoundInterface {
                    prefix_len: 16,
                    ..interface()
                });
            }
            "other WAN address" => {
                mapping.client.external_ips = VecDeque::from([Ok(ip([9, 9, 9, 9]))]);
            }
            _ => {}
        }
        refresh_at(&mut mapping, leased + minutes(5)).await;
        assert_eq!(leases(&mapping)[3..], [lease], "{change}");
        assert!(mapping.held.is_some());
    }
}

/// After a crash the next start finds the old entry. For the same local
/// address it is replaced under the same port. For another address it could
/// just as well belong to a second computer, so it is left to expire.
#[tokio::test(start_paused = true)]
async fn a_leftover_is_reused_for_the_same_address_and_left_for_another() {
    let now = Instant::now();
    let mut same = mapping_on(
        FakeRouter::never_renewing([listed_as("192.168.3.4:7841")]),
        now,
    );
    refresh_at(&mut same, now).await;
    assert_eq!(
        leases(&same),
        [HOUR, DAY],
        "the refusal is learned here too"
    );
    assert_eq!(deletes(&same), 1);
    assert_eq!(same.candidate().unwrap().addr, "8.8.8.8:7841");

    let old = listed_as("192.168.3.77:7841");
    let mut moved = mapping_on(FakeRouter::never_renewing([old.clone()]), now);
    refresh_at(&mut moved, now).await;
    assert_eq!(deletes(&moved), 0);
    assert!(scripted_router(&moved)
        .listed
        .lock()
        .unwrap()
        .contains(&old));
    assert_eq!(moved.candidate().unwrap().addr, "8.8.8.8:61214");
}

/// An entry on a router that takes only permanent ones never expires, so it is
/// checked every 30 minutes, also with a device connected, but never deleted.
#[tokio::test(start_paused = true)]
async fn a_permanent_entry_of_ours_is_never_replaced() {
    let now = Instant::now();
    let permanent = || Err(PreferredPortRefusal::PermanentLeaseOnly("725".into()));
    let conflict = || Err(PreferredPortRefusal::Conflict("718".into()));
    let router = FakeRouter::listing([]);
    *router.add_results.lock().unwrap() = VecDeque::from([
        permanent(),
        Ok(()),
        permanent(),
        conflict(),
        permanent(),
        conflict(),
    ]);
    router.entry_at.lock().unwrap().insert(7841, own_entry());
    let mut mapping = mapping_on(router, now);
    refresh_at(&mut mapping, now).await;
    refresh_at(&mut mapping, now + minutes(30)).await;
    let _phone = connect(&mapping, "8.8.8.8:50000");
    refresh_at(&mut mapping, now + minutes(60)).await;
    assert_eq!(leases(&mapping), [HOUR, 0, HOUR, 0, HOUR, 0]);
    assert_eq!(deletes(&mapping), 0);
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
}
