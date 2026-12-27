//! What people and the log hear when changes of shared permissions don't arrive.

use std::sync::atomic::Ordering;

use tokio::time::Instant;

use super::{
    catch_up_lines_tests::Connected,
    catch_up_tests::{Computer, OTHER_KEY},
    lanes_tests::until,
    protocol::unread_kind,
    reading::{HourlyWarning, Hub, Reading},
    *,
};

const HOUR: Duration = Duration::from_secs(60 * 60);
const HOUR_MS: u64 = 60 * 60 * 1000;
const SINCE: u64 = 1_735_689_600_000;

#[test]
fn a_fault_is_told_after_an_hour_and_an_absence_after_a_day() {
    let start = Instant::now();
    let mut reading = Reading::default();
    assert_eq!(reading.look(start, SINCE, Hub::Reachable), (None, None));

    // The computer with the hub is off for a night, and then it is there but refuses.
    reading.failed(SINCE, "no connection for this group");
    let mut look = |hours: u32, hub| {
        let at = start + HOUR * hours;
        reading.look(at, SINCE + u64::from(hours) * HOUR_MS, hub)
    };
    assert_eq!(look(0, Hub::Away), (None, None));
    assert_eq!(look(10, Hub::Away), (None, None));
    assert_eq!(look(10, Hub::Reachable), (None, None));
    assert_eq!(look(11, Hub::Away), (None, None), "it was there too short");
    assert_eq!(look(12, Hub::Reachable), (None, None));
    reading.refused = Some("the hub refused this computer".into());
    reading.failed(SINCE + 12 * HOUR_MS, "no connection for this group");
    let mut look = |hours: u32, hub| {
        let at = start + HOUR * hours;
        reading.look(at, SINCE + u64::from(hours) * HOUR_MS, hub)
    };
    assert_eq!(
        look(13, Hub::Reachable),
        (Some(SINCE), Some("the hub refused this computer".into()))
    );
    assert_eq!(look(14, Hub::Reachable), (Some(SINCE), None), "told once");
    assert_eq!(look(15, Hub::Away), (Some(SINCE), None), "it isn't over");
    assert_eq!(look(15, Hub::None), (None, None));
    assert!(reading.worked(), "the log hears that it's over");

    // Only away: people hear of it, but it's no fault for the log.
    reading.failed(SINCE, "no connection for this group");
    let mut look = |hours: u32| {
        let at = start + HOUR * hours;
        reading.look(at, SINCE + u64::from(hours) * HOUR_MS, Hub::Away)
    };
    assert_eq!(look(23), (None, None));
    assert_eq!(look(24), (Some(SINCE), None));
    assert!(!reading.worked());
}

#[tokio::test(start_paused = true)]
async fn one_warning_an_hour_gets_through() {
    let warning = HourlyWarning::default();
    assert!(warning.is_due());
    assert!(!warning.is_due());
    tokio::time::advance(HOUR).await;
    assert!(warning.is_due());
}

async fn summary(computer: &Computer) -> Option<String> {
    let (status, summary, _, _) = computer.fixture.carrier.health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    summary
}

/// The computer with the hub is connected, but its Message Bus refuses this one.
#[tokio::test(start_paused = true)]
async fn health_says_that_permission_changes_dont_arrive() {
    let connected = Arc::<Connected>::default();
    let mut computer = Computer::new();
    let carrier = Arc::get_mut(&mut computer.fixture.carrier).unwrap();
    carrier.connections = connected.clone();
    computer.use_others_hub();
    computer.start();
    computer.told_again("the hub is read", 0).await;

    let down = &computer.fixture.bucket.down;
    down.store(true, Ordering::Relaxed);
    computer.connect(None);
    tokio::time::sleep(HOUR * 3).await;
    assert_eq!(summary(&computer).await, None, "that computer is off");

    connected.set(&[OTHER_KEY]);
    tokio::time::sleep(HOUR / 2).await;
    assert_eq!(summary(&computer).await, None);
    tokio::time::sleep(HOUR).await;
    let told = summary(&computer).await.unwrap();
    assert!(
        told.starts_with("Permission changes from your other computers can't be read since 20"),
        "{told}"
    );
    assert!(told.ends_with(" UTC"), "{told}");

    down.store(false, Ordering::Relaxed);
    computer.use_others_hub();
    until("the hub is read again", || {
        computer.fixture.carrier.followed_cut().is_some()
    })
    .await;
    assert_eq!(summary(&computer).await, None);
    computer.stop().await;
}

/// Another computer has a newer version, and takes a permission away in a form that this one
/// doesn't know. A receiver that heard "you have everything" would let the permission count.
#[tokio::test(start_paused = true)]
async fn an_unreadable_removal_holds_up_you_have_everything() {
    let mut computer = Computer::new();
    let bucket = computer.fixture.bucket.clone();
    let put = |key: &str, kind: Option<&str>| {
        let key = (FLEET.to_owned(), Bucket::Records, key.to_owned());
        let mut entries = bucket.entries.lock().unwrap();
        let last = entries.values().map(|entry| entry.revision).max();
        let bytes = kind.map(|kind| {
            json!({"record":{"kind":kind,"fleet_id":key.0,"id":"1"},"signature":""})
                .to_string()
                .into_bytes()
        });
        let entry = BucketEntry {
            key: key.2.clone(),
            revision: last.unwrap_or(0) + 1,
            bytes,
        };
        match entry.bytes {
            Some(_) => entries.insert(key.clone(), entry.clone()),
            None => entries.remove(&key),
        };
        let _ = bucket.updates.send((key, entry));
    };
    let [revoke, deny, grant] =
        ["revoke", "deny", "grant"].map(|kind| format!("{kind}.{}", "1".repeat(32)));
    put(&revoke, Some("fleet-revoke/v9"));
    put(&deny, Some("fleet-deny/v9"));
    put(&grant, Some("fleet-loan/v1"));
    computer.use_others_hub();
    computer.start();
    computer.never_told("two removals can't be read", 0).await;
    assert_eq!(
        summary(&computer).await.as_deref(),
        Some("A permission was taken away in a form this version can't read; update CortexKit on this computer")
    );
    put(&revoke, None);
    computer.never_told("one is still there", 0).await;
    put(&deny, None);
    // Something new that takes nothing away holds up nobody.
    computer
        .told_again("nothing that was taken away is missing", 0)
        .await;
    assert_eq!(summary(&computer).await, None);
    let kinds = computer
        .fixture
        .carrier
        .unknown_kinds
        .lock()
        .unwrap()
        .clone();
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), ["fleet-loan/v1"]);
    computer.stop().await;
}

#[test]
fn only_an_unknown_form_of_this_group_counts_as_unreadable() {
    let (carrier, _dir) = idle_carrier();
    let lease = carrier.active().unwrap();
    let container = |fleet: &str, kind: &str| {
        json!({"record":{"kind":kind,"fleet_id":fleet}})
            .to_string()
            .into_bytes()
    };
    let newer = container(&lease.id, "fleet-revoke/v9");
    let kind = |refusal, bytes: &[u8]| unread_kind(refusal, &lease, bytes);
    assert_eq!(
        kind("kind_unexpected", &newer).as_deref(),
        Some("fleet-revoke/v9")
    );
    assert_eq!(kind("signature_invalid", &newer), None);
    assert_eq!(kind("record_invalid", b"broken"), None);
    assert_eq!(
        kind("kind_unexpected", &container("another", "fleet-revoke/v9")),
        None
    );
    assert_eq!(
        kind("kind_unexpected", &container(&lease.id, "A\nB")).as_deref(),
        Some("other")
    );
}
