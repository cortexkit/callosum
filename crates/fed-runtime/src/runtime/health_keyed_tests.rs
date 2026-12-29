use super::*;

#[test]
fn same_named_peers_keep_independent_health_and_subscription_state() {
    let health = HealthState::default();
    let first = DeviceKeypair::generate().unwrap().public();
    let second = DeviceKeypair::generate().unwrap().public();
    let name = "shared-device-name";

    health.set_for_peer(first, name, "established");
    health.set_for_peer(second, name, "closed:restore_unconfirmed");
    health.subscription_opened_for_peer(first);
    health.subscription_opened_for_peer(second);

    let first_report_key = format!("{name}#{}", first.fingerprint());
    let second_report_key = format!("{name}#{}", second.fingerprint());
    let peers = health.snapshot()["peers"].clone();
    assert_eq!(
        peers.as_object().unwrap().len(),
        2,
        "same-named peers must occupy separate health rows"
    );
    let first_entry = peers
        .get(&first_report_key)
        .expect("first same-named peer remains visible");
    let second_entry = peers
        .get(&second_report_key)
        .expect("second same-named peer remains visible");

    assert_eq!(first_entry["name"], name);
    assert_eq!(first_entry["tunnel"], "established");
    assert_eq!(first_entry["subscriptions_live"], 1);
    assert_eq!(second_entry["name"], name);
    assert_eq!(second_entry["tunnel"], "closed:restore_unconfirmed");
    assert_eq!(second_entry["subscriptions_live"], 1);
    assert_eq!(health.status(), (false, true));

    let observer_health = HealthState::default();
    observer_health
        .last_seen_observer_for_peer(first, name)
        .store(101, std::sync::atomic::Ordering::Relaxed);
    observer_health
        .last_seen_observer_for_peer(second, name)
        .store(202, std::sync::atomic::Ordering::Relaxed);
    let observed_peers = observer_health.snapshot()["peers"].clone();
    assert_eq!(
        observed_peers.as_object().unwrap().len(),
        2,
        "last-seen observers seed one health row for each public key"
    );
    assert_eq!(
        observed_peers[&first_report_key]["last_seen_unix_ms"], 101,
        "last-seen stays bound to the first peer's public key"
    );
    assert_eq!(
        observed_peers[&second_report_key]["last_seen_unix_ms"], 202,
        "last-seen stays bound to the second peer's public key"
    );
}

#[test]
fn retiring_one_same_named_peer_keeps_the_other_and_its_alerts() {
    let (root, shared) = catalog_test_shared("same-name-health-retire", vec![]);
    let registry = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    let first_key = DeviceKeypair::generate().unwrap().public();
    let second_key = DeviceKeypair::generate().unwrap().public();
    let first = registry.add_peer_runtime(
        peer_for_tombstone_test(first_key),
        PeerOrigin::StaticProfile,
    );
    let second = registry.add_peer_runtime(
        peer_for_tombstone_test(second_key),
        PeerOrigin::StaticProfile,
    );
    let name = first.peer.name.as_str();
    shared.health.set_for_peer(first_key, name, "established");
    shared
        .health
        .set_for_peer(second_key, name, "awaiting_dial");
    for key in [first_key, second_key] {
        let fingerprint = key.fingerprint();
        shared
            .health
            .observe_machine_id_conflict(&fingerprint, name, "bound", "announced");
        shared.health.observe_key_record_warning(
            &fingerprint,
            name,
            "sign",
            "key mismatch".to_string(),
        );
    }

    registry
        .peers
        .lock()
        .unwrap()
        .get_mut(&first_key)
        .unwrap()
        .withdrawing = true;
    registry.retire_peer_runtime(first_key, &first.admission);

    let snapshot = shared.health.snapshot();
    let peers = &snapshot["peers"];
    assert_eq!(
        peers.as_object().unwrap().len(),
        1,
        "retirement removes only the selected peer row"
    );
    assert!(peers
        .get(format!("{name}#{}", first_key.fingerprint()))
        .is_none());
    let survivor = peers
        .get(name)
        .expect("retiring one key leaves the other peer's health row");
    assert_eq!(survivor["tunnel"], "awaiting_dial");
    let alerts = &snapshot["identity"];
    for category in ["machine_id_conflicts", "key_record_warnings"] {
        let rows = alerts[category].as_array().unwrap();
        assert_eq!(rows.len(), 1, "retirement clears only that peer's alert");
        assert_eq!(rows[0]["fingerprint"], second_key.fingerprint());
    }

    shared.shutdown.cancel();
    drop((first, second, registry, shared));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn clean_applied_facts_clear_stale_alerts_but_live_conflicts_remain() {
    let (root, shared) = catalog_test_shared("identity-health-clean-applied", vec![]);
    let peer_key = DeviceKeypair::generate().unwrap().public();
    shared
        .store
        .roster_commit(peer_key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();

    let peer_hex = peer_key.to_hex();
    let bound = "a".repeat(32);
    let announced = "b".repeat(32);
    let connection = rusqlite::Connection::open(root.join("store.db")).unwrap();
    connection
        .execute(
            "UPDATE roster SET peer_machine_id = ?1 WHERE peer_pubkey_hex = ?2",
            [bound.as_str(), peer_hex.as_str()],
        )
        .unwrap();
    let ceremony_counter = connection
        .query_row(
            "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
            [peer_hex.as_str()],
            |row| row.get::<_, i64>(0),
        )
        .unwrap();
    drop(connection);

    let peer = peer_for_tombstone_test(peer_key);
    let admission = PeerAdmission::new();
    let fingerprint = peer_key.fingerprint();
    shared
        .health
        .observe_machine_id_conflict(&fingerprint, &peer.name, &bound, "old-announcement");
    shared.health.observe_key_record_warning(
        &fingerprint,
        &peer.name,
        "sign",
        "stale key warning".to_string(),
    );

    let conflicting_facts = fed_core::frame::HelloAnnouncement {
        machine_id: Some(announced.clone()),
        ..Default::default()
    };
    SessionPreparation::record_peer_announcement_blocking(
        &shared,
        &peer,
        &admission,
        Some(ceremony_counter),
        TEST_HUB_ATTEMPT,
        &conflicting_facts,
    );
    let after_conflict = shared.health.identity_alerts_snapshot();
    assert_eq!(
        after_conflict["machine_id_conflicts"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "conflicting applied facts preserve the operator alert"
    );

    SessionPreparation::record_peer_announcement_blocking(
        &shared,
        &peer,
        &admission,
        Some(ceremony_counter),
        TEST_HUB_ATTEMPT,
        &fed_core::frame::HelloAnnouncement::default(),
    );
    let after_clean = shared.health.identity_alerts_snapshot();
    assert!(
        after_clean["machine_id_conflicts"]
            .as_array()
            .unwrap()
            .is_empty(),
        "clean Applied facts clear stale machine-id alerts"
    );
    assert!(
        after_clean["key_record_warnings"]
            .as_array()
            .unwrap()
            .is_empty(),
        "clean Applied facts clear stale key warnings"
    );

    drop((admission, shared));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn tunnel_states_keep_the_health_check_string_labels() {
    let health = HealthState::default();
    let peer_key = DeviceKeypair::generate().unwrap().public();
    let labels = [
        "dialing",
        "awaiting_dial",
        "established",
        "dormant",
        "unpaired",
        FED_SUSPENDED_BYE,
        "closed:transport",
        "closed:peer-requested",
    ];

    for label in labels {
        health.set_for_peer(peer_key, "peer", label);
        assert_eq!(
            health.snapshot()["peers"]["peer"]["tunnel"],
            label,
            "TunnelState preserves the health.check label"
        );
    }
}

#[test]
fn peer_admission_without_exposure_context_mirrors_gate_under_real_key() {
    let peer_key = DeviceKeypair::generate().unwrap().public();
    let peer_name = "no-exposure-context-peer";
    let health = Arc::new(HealthState::default());
    health.set_for_peer(peer_key, peer_name, "established");
    let admission = PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
        peer_key,
        Arc::clone(&health),
        peer_name.to_string(),
        DEFAULT_MAX_BODY_BYTES,
    ));

    assert!(admission.exposure_context.is_none());
    admission.mirror_gate(&MutationGateState::Closed(GateCloseReason::from(
        "test gate closure",
    )));

    let snapshot = health.snapshot();
    let peers = snapshot["peers"].as_object().unwrap();
    assert_eq!(
        peers.len(),
        1,
        "the mirror must not create a second health row"
    );
    assert_eq!(peers[peer_name]["name"], peer_name);
    assert_eq!(
        peers[peer_name]["gate_closed"], true,
        "the gate closure must update the health row under its public key"
    );
}
