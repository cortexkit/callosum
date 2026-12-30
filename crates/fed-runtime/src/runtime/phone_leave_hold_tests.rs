use super::*;

fn runtime_admission(peer: &ConsentPeer) -> Arc<PeerAdmission> {
    let shared = &peer.session.shared;
    let key = peer.harness.peer_public;
    let admission = PeerAdmission::new_for_peer_with_reconnect_authority(
        Arc::clone(&shared.store),
        key,
        Arc::clone(&shared.health),
        "phone".into(),
        DEFAULT_MAX_BODY_BYTES,
        Arc::clone(&shared.roster),
        shared.shutdown.clone(),
    );
    admission.publish_roster_entry(shared.store.roster_entry(key).unwrap().unwrap());
    let (generation, _, _) = admission
        .bind_session(peer.harness.handle.clone(), &peer.harness.negotiated, false)
        .unwrap();
    assert!(admission.final_install(
        generation,
        &peer.harness.link_handle,
        &ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize),
        DEFAULT_MAX_IN_FLIGHT as usize,
    ));
    admission
}

#[tokio::test]
async fn phone_leave_hold_fences_admission_and_push_targets_before_goodbye() {
    let mut fixture = PageFixture::new().await;
    let shared = Arc::clone(&fixture.peer.session.shared);
    let key = fixture.peer.harness.peer_public;
    let admission = runtime_admission(&fixture.peer);
    let phone = phone_management::PhoneManagement::for_session(&fixture.peer.session).unwrap();
    let pairing = fixture.peer.session.pairing_counter.unwrap();
    let _transport =
        shared
            .roster
            .leave_teardown
            .register(key, pairing, fixture.peer.harness.handle.clone());
    let runtime = RendezvousRuntime::new(Arc::clone(&shared), page_router(&fixture.peer));
    shared
        .roster
        .publish(key, shared.store.roster_entry(key).unwrap().unwrap());
    assert_eq!(
        runtime.push_targets_read().unwrap().targets[0].public_key,
        key
    );
    let authority = admission.authority_snapshot();
    assert_eq!(admission.session_refusal(&authority), None);
    assert!(admission.new_session_allowed());

    let pairing_id = fixture.read().await["devices"][0]["pairing_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let store = Arc::clone(&shared.store);
    let hold = crate::blocking::run_blocking("test guarded leave", move || {
        store.guarded_phone_leave(
            key,
            pairing,
            &pairing_id,
            || true,
            || phone.begin_leave_hold(),
        )
    })
    .await
    .unwrap()
    .unwrap();
    hold.committed();

    // This is the same durable roster reader the discovery calls again after
    // the hosted lookups. Its first result above no longer qualifies.
    let roster = runtime.push_targets_read().unwrap();
    assert!(roster.complete && roster.targets.is_empty());
    assert!(!admission.new_session_allowed());
    assert_eq!(
        admission.session_refusal(&authority),
        Some("fed_admission_fenced")
    );
    assert_eq!(
        admission.subscription_recheck(fixture.peer.session.peer(), "callosum", WATCH, &authority),
        Err("fed_admission_fenced")
    );
    assert_eq!(
        PeerAdmission::membership_status_with_store(
            &shared.store,
            fixture.peer.session.peer(),
            &admission,
            PeerOrigin::StaticProfile,
        ),
        PeerMembershipStatus::Leaving,
    );
    runtime.refresh_roster_entry_from_store(key).await;
    assert!(shared.roster.entry(key).is_some());
    assert!(!fixture.peer.harness.handle.is_closed());
    drop(hold);
    fixture
        .peer
        .harness
        .wait_for_peer_bye(RECIPIENT_TOMBSTONED_BYE, Duration::from_secs(30))
        .await;
    runtime.refresh_roster_entry_from_store(key).await;
    assert!(shared.roster.entry(key).is_none());
}

#[tokio::test]
async fn phone_leave_hold_timeout_ends_every_retired_transport_only() {
    let fixture = PageFixture::new().await;
    let second = phone_harness().await;
    let newer = phone_harness().await;
    tokio::time::pause();
    let key = fixture.peer.harness.peer_public;
    let teardown = &fixture.peer.session.shared.roster.leave_teardown;
    let pairing = fixture.peer.session.pairing_counter.unwrap();
    let _old = teardown.register(key, pairing, fixture.peer.harness.handle.clone());
    let _old_other = teardown.register(key, pairing, second.handle.clone());
    let _newer = teardown.register(key, pairing + 1, newer.handle.clone());
    let phone = phone_management::PhoneManagement::for_session(&fixture.peer.session).unwrap();
    let hold = phone.begin_leave_hold();
    let bound = fed_core::session::BYE_WRITE_TIMEOUT;
    tokio::time::advance(bound / 2).await;
    hold.committed();
    assert!(teardown.defers_missing_row(key));
    tokio::time::advance(bound / 2).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while !fixture.peer.harness.handle.is_closed() || !second.handle.is_closed() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("retired transports did not close at the goodbye bound");
    assert!(!teardown.defers_missing_row(key));
    assert!(teardown.fenced(key));
    assert!(!newer.handle.is_closed());
    teardown.newer_pairing(key, pairing + 1);
    assert!(!teardown.fenced(key));
    drop(hold);
    assert!(!newer.handle.is_closed());
}

#[tokio::test]
async fn phone_leave_hold_expiry_precedes_definite_commit_or_rollback() {
    for committed in [false, true] {
        let fixture = PageFixture::new().await;
        let late = phone_harness().await;
        let admission = runtime_admission(&fixture.peer);
        let key = fixture.peer.harness.peer_public;
        let teardown = &fixture.peer.session.shared.roster.leave_teardown;
        let pairing = fixture.peer.session.pairing_counter.unwrap();
        let transport = teardown.register(key, pairing, fixture.peer.harness.handle.clone());
        let phone = phone_management::PhoneManagement::for_session(&fixture.peer.session).unwrap();
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let bound = fed_core::session::BYE_WRITE_TIMEOUT;
        let hold = phone.begin_leave_hold();
        assert!(teardown.defers_missing_row(key));
        tokio::time::advance(bound).await;
        let late_transport = teardown.register(key, pairing, late.handle.clone());
        tokio::time::timeout(Duration::from_secs(30), async {
            while !fixture.peer.harness.handle.is_closed() || !late.handle.is_closed() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the expired hold did not fence the old and late transports before the outcome");
        assert!(
            started.elapsed() <= bound + Duration::from_millis(20),
            "the old and late transports closed after the goodbye bound"
        );
        assert!(!teardown.defers_missing_row(key));
        assert!(!admission.new_session_allowed());

        if committed {
            hold.committed();
            drop(hold);
            assert!(
                teardown.fenced(key),
                "retirement has not been published yet"
            );
            teardown.retirement_published(key);
            drop((transport, late_transport));
            assert!(
                !teardown.fenced(key),
                "confirmed retirement can finish cleanup"
            );
        } else {
            hold.rollback();
            assert!(admission.new_session_allowed());
            assert!(fixture.peer.harness.handle.is_closed());
        }
        tokio::time::resume();
    }
}

#[tokio::test]
async fn phone_leave_hold_rollback_and_unknown_do_not_restore_independent_authority() {
    let fixture = PageFixture::new().await;
    let shared = &fixture.peer.session.shared;
    let key = fixture.peer.harness.peer_public;
    let admission = runtime_admission(&fixture.peer);
    let phone = phone_management::PhoneManagement::for_session(&fixture.peer.session).unwrap();
    let hold = phone.begin_leave_hold();
    assert!(!admission.new_session_allowed());
    hold.rollback();
    assert!(admission.new_session_allowed());

    let unresolved = phone.begin_leave_hold();
    assert!(shared.roster.leave_teardown.defers_missing_row(key));
    drop(unresolved);
    assert!(!shared.roster.leave_teardown.defers_missing_row(key));
    assert!(!admission.new_session_allowed());
    phone.begin_leave_hold().rollback();
    assert!(
        !admission.new_session_allowed(),
        "a later rollback cannot settle the unknown leave"
    );

    let pairing = fixture.peer.session.pairing_counter.unwrap();
    shared.roster.leave_teardown.newer_pairing(key, pairing + 1);
    assert!(admission.new_session_allowed());
    let hold = phone.begin_leave_hold();
    admission.publish_tombstone();
    assert!(admission.hard_fenced());
    hold.rollback();
    assert!(!admission.new_session_allowed());
}
