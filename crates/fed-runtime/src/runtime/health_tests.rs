//! Person-facing summaries and diagnostic metrics for runtime health.

use super::*;
use crate::listener_rate::SourceLimits;
use crate::runtime::{
    LISTENER_SOURCE_HALF_OPEN_CAP, MSG1_RATE_BURST, MSG1_RATE_PER_MINUTE, MSG1_SOURCE_TABLE_CAP,
};
use std::net::{IpAddr, Ipv4Addr};

#[track_caller]
fn assert_health_summary(
    report: (
        HealthStatus,
        Option<String>,
        serde_json::Value,
        Option<Causes>,
    ),
    status: HealthStatus,
    summary: &str,
) {
    assert_eq!(report.0, status);
    assert_eq!(report.1.as_deref(), Some(summary));
    assert!(summary.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS);
}

async fn assert_ok(health: &Arc<HealthState>, case: &str) {
    let report = health.report_async().await;
    assert_eq!(
        (report.0, report.1.as_deref()),
        (HealthStatus::Ok, None),
        "{case}"
    );
}

#[tokio::test(start_paused = true)]
async fn account_outage_needs_a_day_awake_and_a_working_connection() {
    let health = Arc::new(HealthState::default());
    health.set_rendezvous(RendezvousHealth::Unreachable);
    let since = health
        .account_unreachable_since
        .lock()
        .unwrap()
        .unwrap()
        .wall_ms;
    health.set("working computer", "established");
    let minute = Duration::from_secs(60);
    for _ in 0..1437 {
        tokio::time::advance(minute).await;
        health.note_account_outage_time();
    }
    tokio::time::advance(Duration::from_secs(10 * 3600)).await;
    health.note_account_outage_time();
    assert_eq!(
        health
            .account_unreachable_since
            .lock()
            .unwrap()
            .unwrap()
            .observed,
        Duration::from_secs(1439 * 60)
    );
    assert_ok(
        &health,
        "a long gap doesn't count for more than two minutes",
    )
    .await;
    tokio::time::advance(minute).await;
    health.note_account_outage_time();
    let summary = format!(
        "Your CortexKit account couldn't be reached since {}",
        fed_core::time::card_time_utc(&since.to_string())
    );
    assert_health_summary(health.report_async().await, HealthStatus::Ok, &summary);
    health.set("working computer", "away");
    assert_ok(&health, "no other connection is working").await;
    health.set_rendezvous(RendezvousHealth::Connected);
    health.set("working computer", "established");
    assert_ok(&health, "the account recovered").await;
}

#[test]
fn a_failed_renewal_note_uses_the_real_expiry_and_only_warns_within_two_weeks() {
    let expiry = 1_800_000_000_000;
    let two_weeks = 14 * 86_400_000;
    assert_eq!(HealthState::failed_renewal_note(None, expiry - 1), None);
    assert_eq!(
        HealthState::failed_renewal_note(Some(expiry), expiry - two_weeks),
        None
    );
    assert_eq!(HealthState::failed_renewal_note(Some(expiry), expiry), None);
    assert_eq!(
        HealthState::failed_renewal_note(Some(expiry), expiry - two_weeks + 1)
            .map(|note| note.sentence)
            .as_deref(),
        Some("the sign-in to your CortexKit account couldn't be renewed and ends on 2027-01-15")
    );
}

#[tokio::test]
async fn health_summary_counts_only_down_paired_devices_as_unavailable() {
    let health = Arc::new(HealthState::default());
    health.set("connected", "established");
    health.set("sleeping", "away");
    health.set("waiting", "awaiting_dial");
    health.set("retrying", "dialing");
    health.set("suspended", "fed_suspended");
    health.set("discovered, not paired", "unpaired");

    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "1 of 5 paired devices is unavailable",
    );

    let health = Arc::new(HealthState::default());
    let unpaired = DeviceKeypair::generate().unwrap().public();
    health.set("connected", "established");
    health.set_computer_for_peer(unpaired, "unpaired computer", true);
    health.set_for_peer(unpaired, "unpaired computer", "unpaired");
    health.set_poisoned_epoch_for_peer(unpaired, "unpaired computer", Some("epoch".into()));
    let report = health.report_async().await;
    assert_eq!(
        report.3.as_ref().unwrap().first(),
        &causes::unpaired_device_fault()
    );
    assert_health_summary(report, HealthStatus::Degraded, "A device is unavailable");
}

#[tokio::test]
async fn health_summary_counts_connected_computer_with_blocked_sharing_as_unavailable() {
    let health = Arc::new(HealthState::default());
    let computer = DeviceKeypair::generate().unwrap().public();
    health.set_computer_for_peer(computer, "blocked", true);
    health.set_for_peer(computer, "blocked", "established");
    health.set_gate_closed_for_peer(computer, "blocked", "local sharing is paused");
    health.set("healthy", "established");

    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "1 of 2 paired devices is unavailable",
    );
}

#[tokio::test]
async fn health_summary_names_no_reachable_paired_devices_when_failing() {
    let health = Arc::new(HealthState::default());
    health.set("unreachable", "closed:restore_unconfirmed");
    health.set("waiting", "awaiting_dial");

    assert_health_summary(
        health.report_async().await,
        HealthStatus::Failing,
        "No paired device can be reached",
    );
}

#[tokio::test]
async fn health_summary_names_connection_service_refusal_even_without_peers() {
    let health = Arc::new(HealthState::default());
    health.set_rendezvous(RendezvousHealth::Refused);

    assert_health_summary(
        health.report_async().await,
        HealthStatus::Failing,
        "The device connection service refused the connection",
    );
    health.set("connected", "established");
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "The device connection service refused the connection",
    );
}

/// The service was never asked, so it refused nothing, and waiting doesn't help. It's a normal
/// state, as after a sign-out: a lower status would make `ck upgrade` take back the update that
/// noticed it.
#[tokio::test]
async fn health_says_when_only_a_new_sign_in_helps() {
    const SUMMARY: &str =
        "This computer has to sign in to your CortexKit account again; run ck account login --pair";
    let health = Arc::new(HealthState::default());
    health.set_sign_in_again(true);
    for connected in [false, true] {
        if connected {
            health.set("connected", "established");
        }
        for status in [RendezvousHealth::Refused, RendezvousHealth::Unreachable] {
            health.set_rendezvous(status);
            assert_health_summary(health.report_async().await, HealthStatus::Ok, SUMMARY);
        }
    }
    // A held-back device still degrades health, but signing in is the first step.
    health.set("held back", "closed:restore_unconfirmed");
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        &format!("{SUMMARY}; 1 of 2 paired devices is unavailable"),
    );
    // The person has signed in, and another device has to approve it.
    health.set("held back", "established");
    health.set_rendezvous(RendezvousHealth::WaitingForApproval);
    assert_eq!(health.report_async().await.0, HealthStatus::Ok);
}

/// The two computers push each other off the account by turns, so this one is
/// connected most of the time and health must say it all the same.
#[tokio::test]
async fn health_says_when_another_computer_uses_the_same_identity() {
    const SUMMARY: &str =
        "Another computer uses this computer's CortexKit identity, for example because its home \
         folder was copied to a new computer; stop CortexKit on one of the two";
    const MINUTE: u64 = 60;
    let clock = wake::TurnedClock::new();
    let health = Arc::new(HealthState::default());
    health.set_rendezvous(RendezvousHealth::Connected);

    // It can be this computer's own connection from before the network was lost.
    health.connection_superseded();
    assert_ok(&health, "once").await;
    clock.sleep(60 * MINUTE);
    health.connection_superseded();
    assert_ok(&health, "twice, an hour apart").await;

    clock.sleep(59 * MINUTE);
    health.connection_superseded();
    let report = health.report_async().await;
    assert_eq!(report.2["rendezvous"], "connected");
    assert_health_summary(report, HealthStatus::Degraded, SUMMARY);
    clock.sleep(59 * MINUTE);
    assert_health_summary(health.report_async().await, HealthStatus::Degraded, SUMMARY);
    clock.sleep(MINUTE);
    assert_ok(&health, "an hour after the last time").await;
}

#[tokio::test]
async fn health_summary_marks_account_signing_key_mismatch_as_failing() {
    let health = Arc::new(HealthState::default());
    for status in [
        RendezvousHealth::NotEnrolled,
        RendezvousHealth::WaitingForApproval,
        RendezvousHealth::Unreachable,
    ] {
        health.set_rendezvous(status);
        assert_eq!(health.report_async().await.0, HealthStatus::Ok);
    }
    health.set_rendezvous(RendezvousHealth::AccountKeyMismatch);
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Failing,
        "The account signing key does not match the saved key",
    );
    health.set("connected", "established");
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Failing,
        "The account signing key does not match the saved key",
    );
}

#[tokio::test]
async fn health_summary_names_proxy_fault_without_changing_unreachable_metrics() {
    use cortexkit_fed_client::internet::Fault;

    let health = Arc::new(HealthState::default());
    for (fault, summary) in [
        (
            Fault::ProxyUnreachable,
            "Can't reach your CortexKit account: the network's proxy doesn't answer",
        ),
        (
            Fault::ProxyRefused,
            "Can't reach your CortexKit account: the network's proxy refused the connection",
        ),
        (
            Fault::ProxyWantsSignIn,
            "Can't reach your CortexKit account: the network's proxy wants a sign-in",
        ),
        (
            Fault::Other,
            "Can't reach your CortexKit account: the proxy set on this computer can't be used",
        ),
    ] {
        health.set_rendezvous(RendezvousHealth::ProxyFault(fault));
        let report = health.report_async().await;
        assert_eq!(report.2["rendezvous"], "unreachable");
        assert_health_summary(report, HealthStatus::Degraded, summary);
    }
    health.set_rendezvous(RendezvousHealth::Unreachable);
    assert_ok(&health, "an ordinary unreachable connection").await;
    health.set_rendezvous(RendezvousHealth::ProxyFault(Fault::ProxyWantsSignIn));
    health.set_rendezvous(RendezvousHealth::Connected);
    assert_ok(&health, "connected again").await;
}

#[tokio::test(start_paused = true)]
async fn health_summary_reports_elapsed_bus_outage_in_whole_minutes() {
    let health = Arc::new(HealthState::default());
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "Message bus unreachable for 1 minute",
    );
    tokio::time::advance(Duration::from_secs(125)).await;
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "Message bus unreachable for 3 minutes",
    );
}

#[tokio::test(start_paused = true)]
async fn health_summary_puts_failing_cause_first_and_limits_output_to_two_causes() {
    let health = Arc::new(HealthState::default());
    health.set("unreachable", "closed:restore_unconfirmed");
    health.set_identity_unavailable();
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(180)).await;

    assert_health_summary(
        health.report_async().await,
        HealthStatus::Failing,
        "No paired device can be reached; waiting for the vault to load this computer's identity",
    );
}

#[tokio::test(start_paused = true)]
async fn health_summary_puts_module_wide_issue_before_partial_device_outage() {
    let health = Arc::new(HealthState::default());
    health.set("connected", "established");
    health.set("unreachable", "closed:restore_unconfirmed");
    health.note_bus_publish_failed();
    tokio::time::advance(Duration::from_secs(180)).await;

    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "Message bus unreachable for 3 minutes; 1 of 2 paired devices is unavailable",
    );
}

#[tokio::test]
async fn health_summary_names_an_audit_history_problem() {
    let health = Arc::new(HealthState::default());
    *health.audit_chain_broken.lock().unwrap() = Some(42);
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "Device activity history could not be verified",
    );
}

/// While the newest audit commit has failed, health is degraded with one
/// plain sentence and the counts go in the metrics; the next successful
/// commit clears the reason and keeps the count.
#[tokio::test]
async fn health_degrades_while_audit_rows_go_unrecorded_and_clears_after_a_commit() {
    let dir = std::env::temp_dir().join(format!("health-audit-writes-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(
        FedStore::open(&cortexkit_store::StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
    let health = Arc::new(HealthState::default());
    health.attach_audit_store(&store);
    let event = crate::store::AuditEvent {
        ts_unix_ms: 1,
        peer_fingerprint: "fp".into(),
        incarnation: "inc".into(),
        seq: 1,
        module: "m".into(),
        tool: "t".into(),
        decision: "refused".into(),
        outcome: Some("error".into()),
        duration_ms: None,
        detail: None,
    };
    assert_eq!(health.report_async().await.0, HealthStatus::Ok);

    store
        .fault_hooks()
        .arm(crate::store::FaultPoint::BeforeAuditBatchCommit);
    assert!(store.append_audit(&event).is_err());
    let report = health.report_async().await;
    let writes = report.2["audit"]["writes"].clone();
    assert_health_summary(
        report,
        HealthStatus::Degraded,
        "Device activity history isn't being recorded; see the Connected Devices log",
    );
    assert_eq!(writes["failed_commits"], 1);
    assert_eq!(writes["failing"], true);
    assert!(writes["last_failure_unix_ms"].as_u64().is_some());

    store.append_audit(&event).unwrap();
    let report = health.report_async().await;
    assert_eq!((report.0, report.1.as_deref()), (HealthStatus::Ok, None));
    assert_eq!(report.2["audit"]["writes"]["failed_commits"], 1);
    assert_eq!(report.2["audit"]["writes"]["failing"], false);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn health_summary_names_an_unopened_listen_address_in_plain_words() {
    let health = Arc::new(HealthState::default());
    health.set_listen_failed(
        "0.0.0.0:7841",
        &std::io::Error::from(std::io::ErrorKind::AddrInUse),
    );
    let report = health.report_async().await;
    assert_eq!(
        report.2["listen_error"]["address"], "0.0.0.0:7841",
        "metrics keep the exact address"
    );
    assert_health_summary(
        report,
        HealthStatus::Degraded,
        "Can't accept direct connections on 0.0.0.0:7841: the address is in use, so devices \
         connect through the relay until the port is free and Connected Devices restarts",
    );

    // A second reason is left out rather than pushing the line past the limit.
    health.set_rendezvous(RendezvousHealth::AccountKeyMismatch);
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Failing,
        "The account signing key does not match the saved key",
    );

    let worst_ipv6 = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535";
    for (error, words) in [
        (
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            "this computer doesn't allow it",
        ),
        (
            std::io::Error::from(std::io::ErrorKind::AddrNotAvailable),
            "that address isn't on this computer",
        ),
        (
            std::io::Error::other(format!("[odd]\n{{failure}} `{}`", "x".repeat(300))),
            "odd",
        ),
    ] {
        let line = listen_failure_reason("[::1]:7841", &error);
        assert!(line.starts_with("can't accept direct connections on ::1 port 7841: "));
        assert!(line.contains(words), "{line}");
        for address in ["[::1]:7841", worst_ipv6] {
            let line = listen_failure_reason(address, &error);
            assert!(
                line.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS,
                "{line}"
            );
            assert!(
                !line
                    .chars()
                    .any(|ch| ch.is_control()
                        || matches!(ch, '\u{2028}' | '\u{2029}' | '{' | '[' | '`')),
                "the daemon would drop {line:?}"
            );
        }
    }
}

/// The unrecorded-audit reason fits the summary limit beside the longest
/// failing reason.
#[tokio::test]
async fn the_unrecorded_audit_reason_fits_beside_a_failing_reason() {
    let line = format!(
        "The account signing key does not match the saved key; {}",
        AUDIT_ROWS_UNRECORDED
    );
    assert!(line.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS);
    assert!(!AUDIT_ROWS_UNRECORDED.contains(['\n', '{', '"']));
}

/// The person hears why a device that they had unpaired is gone once more, until it's paired.
#[tokio::test]
async fn health_tells_of_the_devices_that_an_older_store_brought_back_without_their_names() {
    use crate::store::introduce_test_support::{key, machine, Rig};
    let computer = key(0x0a);
    let rig = Rig::new(&[computer]);
    rig.pair_by_code(computer, &machine(0xa0), false.into());
    let copy = rig.copy("health-older-store");
    rig.unpair(computer);
    let store = Arc::new(rig.start_with(&copy));
    let health = Arc::new(HealthState::default());
    health.attach_audit_store(&store);
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Ok,
        "A device that was unpaired here is unpaired again, after an older copy of the device list \
         was put back; the Connected Devices log names it, pair it again if you want it",
    );
    store
        .roster_commit(
            computer,
            crate::roster::RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
        )
        .unwrap();
    assert_ok(&health, "paired again").await;

    assert_eq!(unpaired_again_note(0), None);
    for devices in [1, 2, 1_000] {
        let line = unpaired_again_note(devices).unwrap();
        assert!(line.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS);
    }
    for line in [RETIREMENTS_UNREADABLE, DEVICES_WAIT_FOR_RETIREMENTS] {
        assert!(line.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS);
    }
}

/// An older copy of the store was put back and the record of unpaired devices is damaged. While
/// devices are blocked because of that, it's a fault. Without any it's only a note.
#[tokio::test]
async fn a_damaged_record_of_unpaired_devices_lowers_the_status_only_if_devices_wait_for_it() {
    use crate::store::introduce_test_support::{key, machine, Rig};
    let computer = key(0x0a);
    for (paired, status, summary) in [
        (
            false,
            HealthStatus::Ok,
            "The record of the devices you unpaired can't be read; run ck doctor",
        ),
        (
            true,
            HealthStatus::Degraded,
            "An older device list was put back and the record of unpaired devices can't be read, so \
             devices stay blocked; run ck doctor or pair again; another computer has to unpair \
             this one first",
        ),
    ] {
        let rig = Rig::new(&[computer]);
        if paired {
            rig.pair_by_code(computer, &machine(0xa0), false.into());
        }
        let copy = rig.copy("health-damaged-record");
        let record = rig
            .store()
            .data_dir()
            .join(crate::store::ROSTER_RETIREMENTS_JOURNAL);
        std::fs::write(record, b"no entry\n").unwrap();
        let store = Arc::new(rig.start_with(&copy));
        let health = Arc::new(HealthState::default());
        health.attach_audit_store(&store);
        assert_health_summary(health.report_async().await, status, summary);
    }
}

#[tokio::test]
async fn health_notes_fit_around_the_reasons_without_changing_status() {
    const SIGN_IN: &str =
        "This computer has to sign in to your CortexKit account again; run ck account login --pair";
    const PORT: &str =
        "port 7841 is taken on this computer, so Connected Devices listens on port 7842";
    let health = Arc::new(HealthState::default());
    health.set_spare_port(7841, 7842);
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Ok,
        &PORT.replacen('p', "P", 1),
    );
    assert_eq!(health.status(), (false, false));
    health.set_sign_in_again(true);
    health.set_rendezvous(RendezvousHealth::Unreachable);
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Ok,
        &format!("{SIGN_IN}; {PORT}"),
    );
    *health.audit_chain_broken.lock().unwrap() = Some(42);
    let report = health.report_async().await;
    let cause_list = report.3.clone().unwrap();
    assert_health_summary(
        report,
        HealthStatus::Degraded,
        &format!("{SIGN_IN}; device activity history could not be verified"),
    );
    let actual = cause_list.as_slice();
    assert_eq!(actual[0], causes::sign_in_needed());
    assert_eq!(actual[1], causes::history_broken());
    assert_eq!(actual[2], causes::port_moved("7841", "7842"));
    assert_eq!(
        actual.len(),
        3,
        "the cause survives when its note doesn't fit"
    );
    health.set_sign_in_again(false);
    health.set_rendezvous(RendezvousHealth::Disabled);
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        &format!("Device activity history could not be verified; {PORT}"),
    );
    health.set_saved_request_unreadable(true);
    let report = health.report_async().await;
    assert_eq!(
        report.3.unwrap().first(),
        &causes::saved_request_unreadable()
    );
}

#[test]
fn health_causes_keep_reasons_before_notes_up_to_the_wire_limit() {
    let mut issues = HealthIssues {
        failing: Some(HealthReason::new(
            "history check failed",
            causes::history_broken(),
        )),
        ..HealthIssues::default()
    };
    for (index, reason) in issues.degraded.iter_mut().take(7).enumerate() {
        *reason = Some(HealthReason::new(
            "bus unreachable",
            causes::bus_unreachable(index as u64),
        ));
    }
    issues.notes[0] = Some(HealthReason::new(
        "port taken",
        causes::port_moved("7841", "7842"),
    ));
    let list = issues.causes(false).unwrap();
    let actual = list.as_slice();
    assert_eq!(actual.len(), 8);
    assert_eq!(actual[0], causes::history_broken());
    assert_eq!(actual[1], causes::identity_waiting());
    assert_eq!(actual[7], causes::bus_unreachable(5));
}

#[tokio::test]
async fn a_health_check_that_fails_itself_is_not_ok() {
    let health = Arc::new(HealthState::default());
    assert_ok(&health, "before").await;
    *health.before_policy_snapshot.lock().unwrap() = Some(Box::new(|| panic!("scripted")));
    let report = health.report_async().await;
    let error = report.2["error"].as_str().unwrap();
    assert!(error.contains("scripted"), "{error}");
    assert_health_summary(
        report,
        HealthStatus::Degraded,
        "Connected Devices couldn't check its own health; see the Connected Devices log",
    );
}

#[tokio::test]
async fn health_summary_names_newer_keys_seen_by_a_peer() {
    let health = Arc::new(HealthState::default());
    for (fingerprint, device) in [
        ("1", Some(causes::target("1", Some("Laptop")))),
        // With two, the reason names neither.
        ("2", None),
    ] {
        health.identity_alerts().key_record_echoes.insert(
            fingerprint.into(),
            ("Laptop".into(), BTreeMap::from([("seal_x25519".into(), 5)])),
        );
        let mut report = health.report_async().await;
        assert_eq!(
            report.3.take().unwrap().first(),
            &with_device(causes::older_data_here(), device)
        );
        assert_health_summary(
            report,
            HealthStatus::Degraded,
            "A paired device last saw newer keys for this computer",
        );
    }
}

#[tokio::test]
async fn health_summary_names_unreadable_device_policy() {
    let health = Arc::new(HealthState::default());
    health.stored_policy.lock().unwrap().report =
        Some(StoredPolicyReport::unreadable("store unavailable".into()));
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "Could not read or apply saved device sharing settings",
    );
}

#[tokio::test]
async fn health_summary_names_address_discovery_failure() {
    let health = Arc::new(HealthState::default());
    health.set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "Could not find network addresses to share with paired devices",
    );
}

#[tokio::test]
async fn health_summary_names_lost_incoming_connection_route() {
    let health = Arc::new(HealthState::default());
    health.set_wan_port_mapping(
        crate::wan_mapping::MappingState::Lost {
            reason: "detailed mapping error".into(),
            degraded: true,
        },
        None,
    );
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "The network route for incoming device connections was lost",
    );
}

/// A device is unpaired and paired again at the same moment: the end of the old
/// pairing takes the entry away while the new one is being written into it.
#[test]
fn a_device_can_be_written_while_its_end_takes_its_entry_away() {
    let health = Arc::new(HealthState::default());
    let peer = DeviceKeypair::generate().unwrap().public();
    let over = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                health.peers.lock().unwrap().remove(&peer);
            }
        });
        let written = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for _ in 0..200_000 {
                health.set_computer_for_peer(peer, "device", true);
                health.last_seen_observer_for_peer(peer, "device");
            }
        }));
        over.store(true, Ordering::Relaxed);
        assert!(written.is_ok());
    });
    health.set_computer_for_peer(peer, "device", true);
    assert!(health.peers.lock().unwrap()[&peer].computer);
}

#[tokio::test]
async fn health_summary_names_a_session_fault_until_the_next_good_session() {
    for computer in [false, true] {
        let health = Arc::new(HealthState::default());
        let peer = DeviceKeypair::generate().unwrap().public();
        health.set_computer_for_peer(peer, "device", computer);
        health.set_session_ended_for_peer(
            peer,
            "device",
            &CloseReason::Violation {
                what: "bad frame".into(),
            },
        );
        for waiting in ["awaiting_dial", "dialing", "away"] {
            health.set_for_peer(peer, "device", waiting);
            assert_health_summary(
                health.report_async().await,
                HealthStatus::Degraded,
                "A connection to a paired device failed",
            );
        }
        health.set_for_peer(peer, "device", "established");
        health.set_session_ended_for_peer(peer, "device", &CloseReason::Stale);
        assert_ok(&health, "a good session ends the fault").await;
    }
}

#[tokio::test]
async fn health_summary_names_failed_shared_feature_exchange() {
    let health = Arc::new(HealthState::default());
    let computer = DeviceKeypair::generate().unwrap().public();
    health.set_for_peer(computer, "computer", "established");
    health.set_catalog_refusal_for_peer(computer, Some("detailed catalog error".into()));
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "Could not update which features are shared with a paired device",
    );
}

#[tokio::test]
async fn health_stays_ok_during_the_grace_time_after_a_session() {
    let health = Arc::new(HealthState::default());
    health.set_dormant("phone", Instant::now() + Duration::from_secs(30));
    assert_ok(&health, "the grace time after a session").await;
}

/// Health for each state a paired device can be in, alone on this computer,
/// both for a computer and for any other class (a phone, a desktop app, a
/// simulator or an unknown class).
#[tokio::test]
async fn health_follows_the_table_of_device_states() {
    const UNREACHABLE: Option<&str> = Some("No paired device can be reached");
    const FAULT: Option<&str> = Some("A connection to a paired device failed");
    const UNPAIRED_THERE: Option<&str> =
        Some("A paired computer no longer accepts this one; pair them again");
    enum State {
        Label(&'static str),
        Dormant,
        Ended(CloseReason),
        PoisonedEpoch,
        ClosedGate(&'static str),
    }
    use State::*;

    let ended_by = |code: &str| {
        [
            CloseReason::PeerBye { code: code.into() },
            CloseReason::LocalBye { code: code.into() },
            CloseReason::LocalClose { code: code.into() },
        ]
    };
    // (state, summary for other classes, summary for a computer); no summary
    // is `ok`.
    let mut rows = vec![
        (Label("established"), None, None),
        (Dormant, None, None),
        (Label("awaiting_dial"), None, None),
        (Label("dialing"), None, None),
        (Label("closed:dormant_grace_elapsed"), None, None),
        (Label("closed:tombstoned"), None, None),
        (
            Label("closed:restore_unconfirmed"),
            UNREACHABLE,
            UNREACHABLE,
        ),
        (Label("fed_suspended"), UNREACHABLE, UNREACHABLE),
        (PoisonedEpoch, None, UNREACHABLE),
        (ClosedGate("store recovery pending"), None, UNREACHABLE),
        (ClosedGate("session recovery incomplete"), None, UNREACHABLE),
        (ClosedGate("peer session closed"), None, None),
        (ClosedGate("no active session"), None, None),
        (ClosedGate("peer entered dormant state"), None, None),
        (ClosedGate("session recovery has not completed"), None, None),
        (ClosedGate(SNAPSHOT_ABSENT_BYE), None, None),
    ];
    for reason in [
        CloseReason::Stale,
        CloseReason::LocalOverload { queue: "events" },
        CloseReason::Transport {
            what: "connection reset".into(),
        },
        CloseReason::TransportClosed { code: None },
        CloseReason::TransportClosed { code: Some(4000) },
    ] {
        rows.push((Ended(reason), None, None));
    }
    rows.push((
        Ended(CloseReason::Violation {
            what: "bad frame".into(),
        }),
        FAULT,
        FAULT,
    ));
    for code in [
        SHUTDOWN_BYE,
        FED_REKEY_BYE,
        FED_REKEY_NEEDED_BYE,
        DUPLICATE_SESSION_BYE,
        SNAPSHOT_ABSENT_BYE,
        STARTUP_BUFFER_OVERFLOW_BYE,
        "fed_admission_fenced",
        "fed_recovery_incomplete",
        "a_code_this_version_does_not_know",
    ] {
        rows.extend(ended_by(code).map(|reason| (Ended(reason), None, None)));
    }
    for code in [
        "fed_protocol_violation",
        "fed_version_unsupported",
        "fed_limits_unsupported",
        "fed_feature_downgrade",
        INCOMPATIBLE_DAEMON_BYE,
        FED_SUSPENDED_BYE,
        SENDER_MEMBERSHIP_FENCED_BYE,
    ] {
        rows.extend(ended_by(code).map(|reason| (Ended(reason), FAULT, FAULT)));
    }
    // A computer that refuses this one was unpaired by a person there. This side sends the
    // same code when the device itself was removed from the account.
    let [by_peer, by_us, by_us_unsent] = ended_by(RECIPIENT_TOMBSTONED_BYE);
    rows.push((Ended(by_peer), FAULT, UNPAIRED_THERE));
    rows.push((Ended(by_us), None, None));
    rows.push((Ended(by_us_unsent), None, None));

    for (state, other_class, computer_class) in &rows {
        for (computer, expected) in [(false, other_class), (true, computer_class)] {
            let health = Arc::new(HealthState::default());
            let peer = DeviceKeypair::generate().unwrap().public();
            health.set_computer_for_peer(peer, "device", computer);
            let case = match state {
                Label(label) => {
                    health.set_for_peer(peer, "device", *label);
                    (*label).to_owned()
                }
                Dormant => {
                    let deadline = Instant::now() + Duration::from_secs(30);
                    health.set_dormant_for_peer(peer, "device", deadline);
                    "dormant".to_owned()
                }
                Ended(reason) => {
                    health.set_session_ended_for_peer(peer, "device", reason);
                    format!("{reason:?}")
                }
                PoisonedEpoch => {
                    health.set_poisoned_epoch_for_peer(peer, "device", Some("epoch".into()));
                    "poisoned epoch".to_owned()
                }
                ClosedGate(reason) => {
                    health.set_gate_closed_for_peer(peer, "device", *reason);
                    format!("gate closed: {reason}")
                }
            };
            let status = match *expected {
                None | UNPAIRED_THERE => HealthStatus::Ok,
                UNREACHABLE => HealthStatus::Failing,
                _ => HealthStatus::Degraded,
            };
            let report = health.report_async().await;
            assert_eq!(
                (report.0, report.1.as_deref()),
                (status, *expected),
                "{case}, computer: {computer}"
            );
        }
    }
}

/// Two computers unpaired this one. The line counts them, the cause names one, and a good session
/// with one of them leaves the other.
#[tokio::test]
async fn health_says_which_computers_unpaired_this_one() {
    let health = Arc::new(HealthState::default());
    let bye = CloseReason::PeerBye {
        code: RECIPIENT_TOMBSTONED_BYE.into(),
    };
    let mut peers = ["studio", "laptop"].map(|name| {
        let peer = DeviceKeypair::generate().unwrap().public();
        health.set_computer_for_peer(peer, name, true);
        health.set_session_ended_for_peer(peer, name, &bye);
        (peer.fingerprint(), peer, name)
    });
    peers.sort_by(|a, b| a.0.cmp(&b.0));
    let named = |report: &Option<fed_core::causes::Causes>, peer: &(String, PublicKey, &str)| {
        let causes = serde_json::to_value(report).unwrap();
        assert_eq!(causes[0]["code"], "removed_by_computer", "{causes}");
        assert!(causes.to_string().contains(peer.2), "{causes}");
    };
    let (status, summary, _, causes) = health.report_async().await;
    assert_eq!(status, HealthStatus::Ok);
    assert_eq!(
        summary.as_deref(),
        Some("2 paired computers no longer accept this one; pair them again")
    );
    named(&causes, &peers[0]);

    let follower = peers[1].1;
    let failed = CloseReason::PeerBye {
        code: FED_SUSPENDED_BYE.into(),
    };
    health.set_session_ended_for_peer(follower, peers[1].2, &failed);
    health.set_gate_closed_for_peer(follower, peers[1].2, FED_SUSPENDED_BYE);
    assert_eq!(health.report_async().await.0, HealthStatus::Ok);
    assert!(health.peer_snapshot(follower)["transport_fault"].is_null());

    health.set_for_peer(peers[0].1, peers[0].2, "established");
    let (status, _, _, causes) = health.report_async().await;
    assert_eq!(status, HealthStatus::Ok);
    named(&causes, &peers[1]);

    health.set_session_ended_for_peer(peers[0].1, peers[0].2, &failed);
    let (status, _, _, causes) = health.report_async().await;
    assert_eq!(status, HealthStatus::Degraded);
    let causes = serde_json::to_value(causes).unwrap();
    assert_eq!(causes[0]["code"], "device_link_failed", "{causes}");
    assert_eq!(causes[1]["code"], "removed_by_computer", "{causes}");
}

/// A device removed from the account counts neither as unavailable nor as
/// paired, whatever its last session left behind.
#[tokio::test]
async fn health_ignores_a_removed_device_beside_a_connected_one() {
    let health = Arc::new(HealthState::default());
    health.set("connected", "established");
    let removed = DeviceKeypair::generate().unwrap().public();
    health.set_computer_for_peer(removed, "removed", true);
    health.set_session_ended_for_peer(
        removed,
        "removed",
        &CloseReason::Violation {
            what: "bad frame".into(),
        },
    );
    health.set_gate_closed_for_peer(removed, "removed", RECIPIENT_TOMBSTONED_BYE);
    health.set_for_peer(removed, "removed", "closed:tombstoned");
    assert_ok(&health, "a removed device beside a connected one").await;

    health.set("suspended", "fed_suspended");
    assert_health_summary(
        health.report_async().await,
        HealthStatus::Degraded,
        "1 of 2 paired devices is unavailable",
    );

    // Paired again, it starts without the old fault.
    health.set_gate_closed_for_peer(removed, "removed", "no active session");
    health.set_for_peer(removed, "removed", "awaiting_dial");
    health.set("suspended", "established");
    assert_ok(&health, "a removed device that was paired again").await;
}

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
