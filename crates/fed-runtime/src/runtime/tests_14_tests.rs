
    #[cfg(test)]
    #[tokio::test]
    async fn reconcile_reassertion_after_static_widen_keeps_live_authority_untouched() {
        let (root, _store, admission, _peer) = exposure_test_authority();
        let added = exposure_entry("mod", "added");
        {
            let mut state = admission.state.lock().unwrap();
            state.static_expose = vec![added.clone()].into();
            state.capability_generation += 1;
        }
        let before = admission.authority_snapshot();
        let latch_before = admission.state.lock().unwrap().latch_owner;
        let retry_before = admission.exposure_retry_state();
        assert!(
            admission
                .reconcile_exposure(MemberExposureClaims::from_claim(None, false))
                .await
        );
        let after = admission.authority_snapshot();
        assert_eq!(before, after);
        assert_eq!(admission.state.lock().unwrap().latch_owner, latch_before);
        assert_eq!(admission.exposure_retry_state(), retry_before);
        assert_eq!(&*after.static_expose, &[added]);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn pure_widening_after_roster_downgrade_persists_max_live_and_durable_plus_one() {
        let (root, store, _initial, peer) = exposure_test_authority();
        let narrow = exposure_entry("mod", "read");
        let wider = exposure_entry("mod", "write");
        store
            .exposure_record_set_for_test(
                peer,
                &DurableExposureRecord {
                    org_grant_exposure: Some(vec![narrow.clone()]),
                    exposure_provenance: ExposureProvenance::OrgGrant,
                    exposure_generation: 0,
                    authority_generation: 0,
                },
            )
            .unwrap();
        let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "generation-peer".into(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.state.lock().unwrap().static_expose = vec![narrow.clone(), wider.clone()].into();
        assert!(admission.publish_roster_downgrade(RosterEntry::local(LocalTrust::Pending, 1)));
        let after_downgrade = admission.authority_snapshot().authority_generation;
        assert!(after_downgrade > 0);
        assert!(
            admission
                .reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![narrow, wider]),
                    true
                ))
                .await
        );
        let committed = store.exposure_record(peer).unwrap().unwrap();
        assert_eq!(committed.authority_generation, after_downgrade + 1);
        assert_eq!(
            admission.authority_snapshot().authority_generation,
            committed.authority_generation
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn durable_install_never_rolls_back_live_generation_and_bumps_changed_authority() {
        let peer_key = DeviceKeypair::generate().unwrap().public();
        let admission = PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
            peer_key,
            Arc::new(HealthState::default()),
            "generation-test".into(),
            DEFAULT_MAX_BODY_BYTES,
        ));
        let mut state = admission.state.lock().unwrap();
        state.authority_generation = 9;
        let record = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("stub", "new")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 1,
            authority_generation: 2,
        };
        assert!(install_exposure_record_locked(&mut state, record.clone()));
        assert_eq!(state.authority_generation, 10);
        assert!(install_exposure_record_locked(&mut state, record.clone()));
        assert_eq!(state.authority_generation, 10);
        let newer = DurableExposureRecord {
            org_grant_exposure: None,
            exposure_provenance: ExposureProvenance::Local,
            authority_generation: 12,
            ..record
        };
        assert!(install_exposure_record_locked(&mut state, newer));
        assert_eq!(state.authority_generation, 12);
    }
    /// One device's permissions can't be changed for a moment, for each of the
    /// reasons there are. The other one gets its new ones in the same pass, and the
    /// first one gets them as soon as nothing holds it up any more.
    #[cfg(test)]
    #[test]
    fn a_device_that_is_held_up_leaves_the_permissions_of_the_others_to_apply() {
        let (root, mut shared) = catalog_test_shared("held-up-exposure-apply", Vec::new());
        let a = DeviceKeypair::generate().unwrap().public();
        let b = DeviceKeypair::generate().unwrap().public();
        let make_profile = |operation: &str| {
            let raw = format!(
                r#"{{"device_key_path":"/tmp/fed.key","expose_profiles":{{"{operation}":{{"expose":[{{"module":"stub","tool":"{operation}"}}]}}}},"peers":[{{"name":"a","public_key_hex":"{}","expose_profile":"{operation}","bind_identity":{{"project_root":".","session":"s"}}}},{{"name":"b","public_key_hex":"{}","expose_profile":"{operation}","bind_identity":{{"project_root":".","session":"s"}}}}]}}"#,
                a.to_hex(),
                b.to_hex()
            );
            Profile::parse(&raw, shared.keypair.public()).unwrap()
        };
        let boot = make_profile("boot");
        let (first, second, third) = (
            make_profile("first"),
            make_profile("second"),
            make_profile("third"),
        );
        Arc::get_mut(&mut shared).unwrap().profile = boot;
        let (_, _, runtime) = build_runtimes_with_control(shared);
        let (a_admission, b_admission) = {
            let peers = runtime.peers.lock().unwrap();
            (
                Arc::clone(&peers[&a].admission),
                Arc::clone(&peers[&b].admission),
            )
        };
        // The permission of each device, and the group that is shown for it.
        let assert_applied = |to_a: &str, to_b: &str| {
            for (key, admission, group) in [(a, &a_admission, to_a), (b, &b_admission, to_b)] {
                assert_eq!(
                    admission.authority_snapshot().static_expose.as_ref(),
                    &[exposure_entry("stub", group)]
                );
                let shown = runtime
                    .shared
                    .sharing
                    .access_profile(key, &runtime.shared.profile);
                assert_eq!(shown.unwrap().1.as_deref(), Some(group));
            }
        };

        let latch = b_admission.reconcile_lock.try_lock().unwrap();
        assert_eq!(runtime.apply(&first), Err((vec!["b".into()], false)));
        assert_applied("first", "boot");
        drop(latch);
        assert_eq!(runtime.apply(&first), Ok(()));
        assert_applied("first", "first");

        b_admission.lock_state().pending_exposure_retry = Some(ExposureRetryRequest {
            token: 1,
            cas_base: 0,
            phase2_authority: 0,
            target: None,
            record: DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                authority_generation: 0,
            },
        });
        assert_eq!(runtime.apply(&second), Err((vec!["b".into()], false)));
        assert_applied("second", "first");
        b_admission.lock_state().pending_exposure_retry = None;
        assert_eq!(runtime.apply(&second), Ok(()));
        assert_applied("second", "second");

        b_admission.lock_state().capability_generation = u64::MAX;
        assert_eq!(runtime.apply(&third), Err((vec!["b".into()], true)));
        assert_applied("third", "second");
        assert!(matches!(
            b_admission.lock_state().gate,
            MutationGateState::Closed(_)
        ));
        runtime.shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn live_static_widening_republishes_connected_catalog_without_local_generation_change() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let catalog = sender_local_catalog(
            7,
            vec![sender_local_module(
                "remote".into(),
                vec!["mutate".into(), "added".into()],
                Vec::new(),
            )],
        );
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(catalog))));
        let attempts = Arc::clone(&session.snapshot_send_attempts);
        let shutdown = session.shared.shutdown.clone();
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&session.peer.public_key)
            .unwrap()
            .admission = Arc::clone(&harness.admission);
        let task = tokio::spawn(session.run(events));
        let (_, first) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert_eq!(first["modules"][0]["tools"].as_array().unwrap().len(), 1);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let before_attempts = attempts.load(Ordering::Relaxed);
        let before_generation = runtime
            .shared
            .catalog_tx
            .borrow()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .generation;
        let mut candidate = runtime.shared.profile.clone();
        candidate.peers[0]
            .expose
            .push(exposure_entry("remote", "added"));
        assert_eq!(runtime.apply(&candidate), Ok(()));
        let (_, widened) = catalog_frame(harness.next_peer_catalog_frame().await);
        let names = widened["modules"][0]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(
            names.contains(&"mutate") && names.contains(&"added"),
            "widened catalog: {widened}"
        );
        assert_eq!(attempts.load(Ordering::Relaxed), before_attempts + 1);
        assert_eq!(
            runtime
                .shared
                .catalog_tx
                .borrow()
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .generation,
            before_generation
        );
        shutdown.cancel();
        let _ = task.await.unwrap();
        harness.cleanup();
    }
    // Authority changes reach the session loop through `notify_waiters`, which
    // only wakes a waiter registered at that moment. Here the loop is parked in
    // the blocking-pool store step that records a keepalive's confirmed
    // watermark while the peer's exposure widens. The loop must still send the
    // widened catalog once that store step returns, without relying on the
    // periodic maintenance tick to notice the change.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn exposure_change_during_session_store_step_republishes_without_maintenance_tick() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (mut session, events, _dispatch, _link) = harness.peer_session(None, None);
        // The maintenance tick also republishes the catalog. Push it far past
        // the anti-hang bound below so only the authority wake can deliver the
        // widened catalog in time.
        let mut peer = (*session.peer).clone();
        peer.keepalive_interval_ms = 3_600_000;
        session.peer = Arc::new(peer);
        let catalog = sender_local_catalog(
            7,
            vec![sender_local_module(
                "remote".into(),
                vec!["mutate".into(), "added".into()],
                Vec::new(),
            )],
        );
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(catalog))));
        let shutdown = session.shared.shutdown.clone();
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&session.peer.public_key)
            .unwrap()
            .admission = Arc::clone(&harness.admission);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        *session.before_confirmation_store.lock().unwrap() = Some(Box::new(move || {
            let _ = entered_tx.send(());
            release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        }));
        let task = tokio::spawn(session.run(events));
        let (_, first) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert_eq!(first["modules"][0]["tools"].as_array().unwrap().len(), 1);

        // The session driver absorbs a keepalive without confirmations. One
        // carrying a confirmed watermark (the highest effect the peer has
        // acknowledged) is delivered to the session loop, which records it in
        // the store step held by the hook above.
        let watermark = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        };
        send_peer_wire_frame(
            &mut harness,
            fed_core::session::keepalive_header(Some(&watermark)),
            &[],
        )
        .await;
        timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("keepalive confirmation store step was not reached")
            .unwrap();
        let before = harness.admission.authority_snapshot().capability_generation;
        let mut candidate = runtime.shared.profile.clone();
        candidate.peers[0]
            .expose
            .push(exposure_entry("remote", "added"));
        assert_eq!(runtime.apply(&candidate), Ok(()));
        // The exposure change must be published while the keepalive store step
        // is still held; a change published after release would be seen by the
        // loop's next select and prove nothing about the held window.
        assert!(harness.admission.authority_snapshot().capability_generation > before);
        release_tx.send(()).unwrap();

        let widened = timeout(Duration::from_secs(30), async {
            loop {
                let frame = harness.next_peer_frame(Duration::from_secs(3_600)).await;
                if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                    return frame;
                }
            }
        })
        .await
        .expect("exposure change published during a session store step was not republished");
        let (_, widened) = catalog_frame(widened);
        let names = widened["modules"][0]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(
            names.contains(&"mutate") && names.contains(&"added"),
            "widened catalog: {widened}"
        );
        shutdown.cancel();
        let _ = task.await.unwrap();
        harness.cleanup();
    }
    // The compare-and-swap hook controls the race. SQLite runs on real blocking
    // threads, so frame reads use a wall-clock anti-hang bound rather than
    // auto-advancing paused time while a store task is still pending.
    #[cfg(test)]
    #[tokio::test]
    async fn lower_generation_cas_winner_after_static_catalog_bump_republishes_winner() {
        let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let local = sender_local_catalog(
            7,
            vec![sender_local_module(
                "remote".into(),
                vec!["mutate".into(), "added".into(), "winner".into()],
                Vec::new(),
            )],
        );
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local))));
        let admission = Arc::clone(&harness.admission);
        let store = Arc::clone(&session.shared.store);
        let peer_key = session.peer.public_key;
        let shutdown = session.shared.shutdown.clone();
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&peer_key)
            .unwrap()
            .admission = Arc::clone(&admission);
        let task = tokio::spawn(session.run(events));
        let _ = harness.next_peer_catalog_frame().await;
        let mut candidate = runtime.shared.profile.clone();
        candidate.peers[0]
            .expose
            .push(exposure_entry("remote", "added"));
        assert_eq!(runtime.apply(&candidate), Ok(()));
        let (_, added) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert!(added["modules"][0]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "added"));
        let cataloged = admission.authority_snapshot().authority_generation;
        let winning = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("remote", "winner")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 1,
            authority_generation: 0,
        };
        let store_for_hook = Arc::clone(&store);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureAfterLatch, move || {
                assert!(store_for_hook
                    .exposure_compare_and_swap(peer_key, 0, &winning)
                    .unwrap());
            });
        assert!(
            !admission
                .reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![exposure_entry("remote", "stale")]),
                    true
                ))
                .await
        );
        let after = admission.authority_snapshot();
        assert!(
            after.authority_generation > cataloged,
            "a lower durable generation cannot roll back the catalog key: cataloged={cataloged}, after={after:?}, durable={:?}", store.exposure_record(peer_key).unwrap()
        );
        assert_eq!(
            after.org_grant_exposure.as_deref(),
            Some(&[exposure_entry("remote", "winner")][..])
        );
        let mut saw_winner = false;
        for _ in 0..3 {
            let (_, body) = catalog_frame(harness.next_peer_catalog_frame().await);
            if body["modules"].as_array().unwrap().iter().any(|module| {
                module["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|tool| tool["name"] == "winner")
            }) {
                saw_winner = true;
                break;
            }
        }
        assert!(
            saw_winner,
            "CAS winner must reach the connected peer rather than being deduplicated"
        );
        shutdown.cancel();
        let _ = task.await.unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn snapshot_store_wait_rechecks_authority_before_publication() {
        let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let local = sender_local_catalog(
            7,
            vec![sender_local_module(
                "remote".into(),
                vec!["mutate".into(), "winner".into()],
                Vec::new(),
            )],
        );
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&session.peer.public_key)
            .unwrap()
            .admission = Arc::clone(&harness.admission);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *session.before_snapshot_mint.lock().unwrap() = Some(Box::new(move || {
            let _ = entered_tx.send(());
            release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        }));
        let work = tokio::spawn(async move {
            let mut last_sent = None;
            session.send_snapshot(&local, &mut last_sent).await;
        });
        timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("snapshot generation mint was not reached")
            .unwrap();
        let mut changed = runtime.shared.profile.clone();
        changed.peers[0].expose = vec![exposure_entry("remote", "winner")];
        assert_eq!(runtime.apply(&changed), Ok(()));
        release_tx.send(()).unwrap();
        work.await.unwrap();
        let (_, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        let tools = body["modules"][0]["tools"].as_array().unwrap();
        assert_eq!(
            tools
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["winner"],
            "snapshot published stale exposure captured before store work"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn live_static_narrowing_fences_parked_call_but_keeps_control_surface() {
        let mut harness = Harness::new(&[]).await;
        let kept = exposure_entry("remote", "kept");
        let withdrawn = exposure_entry("remote", "mutate");
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, _link) = harness.peer_session_with_catalog_and_exposure(
            None,
            None,
            &[withdrawn.clone(), kept.clone()],
            catalog,
        );
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&session.peer.public_key)
            .unwrap()
            .admission = Arc::clone(&harness.admission);
        let before = harness.admission.authority_snapshot();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let parked_admission = Arc::clone(&harness.admission);
        let parked_peer = Arc::clone(&session.peer);
        let parked = tokio::spawn(async move {
            release_rx.await.unwrap();
            parked_admission
                .final_start(
                    &parked_peer,
                    CallSurfaceKind::Tool,
                    "remote",
                    "mutate",
                    &before,
                )
                .is_some()
        });
        let mut candidate = session.shared.profile.clone();
        candidate.peers[0].expose = vec![kept];
        assert_eq!(runtime.apply(&candidate), Ok(()));
        release_tx.send(()).unwrap();
        assert!(
            !parked.await.unwrap(),
            "a call captured before withdrawal cannot start afterward"
        );
        let after = harness.admission.authority_snapshot();
        assert!(
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Tool,
                    "remote",
                    "mutate",
                    &after
                )
                .is_none(),
            "fresh authority must refuse the removed surface"
        );
        let running = harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "kept",
                &after,
            )
            .expect("still-exposed control must remain usable");
        drop(running);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn final_start_rechecks_current_exposure_and_allows_running_calls_to_finish() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        harness.admission.state.lock().unwrap().static_expose =
            session.peer().expose.clone().into();
        let snapshot = harness.admission.authority_snapshot();
        let running = harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "mutate",
                &snapshot,
            )
            .expect("the exposed call starts under the original authority");

        assert!(harness
            .admission
            .set_org_grant_exposure(Some(Vec::new()), ExposureProvenance::OrgGrant));
        assert!(
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Tool,
                    "remote",
                    "mutate",
                    &snapshot,
                )
                .is_none(),
            "a call authorized before withdrawal must fail the final-start fence"
        );
        assert_eq!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .inbound_dispatches,
            1,
            "the already-running call remains admitted"
        );
        drop(running);
        assert_eq!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .inbound_dispatches,
            0
        );
        harness.cleanup();
    }
    /// A suspended node loses EVERY capability at once.
    ///
    /// This is the invariant behind the F7 fence, and it is deliberately ONE test
    /// rather than one per call site. The fence is read at roughly twenty
    /// production sites and they SHADOW EACH OTHER: neutering any single read
    /// leaves the whole suite green, while forcing the predicate true at the
    /// authority fails it (see the note on `LocalMembershipAuthority::gate`).
    /// Twenty tests would pin twenty call sites; the property that actually
    /// matters is that no capability survives the suspension.
    ///
    /// It matters because these sites guard DISTINCT capabilities rather than
    /// rechecking one window. A partial fence is not a narrower fence -- it is a
    /// node that has lost some powers and kept others, which is a state the
    /// design never describes and nothing else would notice.
    #[cfg(test)]
    #[tokio::test]
    async fn a_suspended_node_loses_every_capability_at_once() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        drop(session);
        let snapshot = harness.admission.authority_snapshot();
        let local = || harness.admission.local_membership.gate();

        // Each closure exercises a DIFFERENT standalone read of the fence.
        let inbound_permit = |gen: u64| {
            harness
                .admission
                .inbound_permit_with_local_generation(
                    snapshot.session_generation,
                    snapshot.authority_generation,
                    gen,
                )
                .is_some()
        };
        let outbound_facts = || harness.admission.pure_facts().is_some();
        let exact_session = || {
            harness
                .admission
                .current_exact_session(snapshot.session_generation)
                .is_some()
        };
        // Acquire the permit BEFORE the downgrade and dispatch AFTER it. Taking
        // it afterwards would be shadowed: `inbound_permit` refuses first, so
        // `admit_dispatch`'s own read of the fence is never reached and the
        // assertion would pass without exercising it -- the same shadowing this
        // test exists to describe, reproduced inside the test itself. It is also
        // the realistic ordering: a permit taken while healthy, dispatched after
        // the suspension lands.
        let held_permit = harness
            .admission
            .inbound_permit_with_local_generation(
                snapshot.session_generation,
                snapshot.authority_generation,
                local().generation,
            )
            .expect("a permit must be available before the downgrade");

        // Positive control: every capability is available while membership holds.
        // Without it the refusals below are satisfied by an authority that refuses
        // everything, which is a dead node rather than a fenced one.
        assert!(inbound_permit(local().generation), "inbound permit before");
        assert!(outbound_facts(), "outbound facts before");
        assert!(exact_session(), "exact session before");
        assert!(
            !harness.admission.membership_refused(),
            "membership must not read as refused before the downgrade"
        );

        let suspended = harness
            .admission
            .local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                    device_class: None,
                    gone_from_account: false,
                },
                false,
            )
            .expect("the downgrade advances a generation");

        // ALL of them, not any of them. Each assertion names its capability so a
        // partial failure says which power survived rather than just "false".
        assert!(
            !inbound_permit(suspended),
            "a suspended node must not admit an inbound permit"
        );
        assert!(
            !outbound_facts(),
            "a suspended node must not resolve outbound session facts"
        );
        assert!(
            !exact_session(),
            "a suspended node must not resolve an exact session"
        );
        // Dispatch is refused too. Honest scope note: `admit_dispatch` compares
        // BOTH the fence and the local generation, and `latch_downgrade` advances
        // the generation, so the generation term trips first and shadows the
        // fence read here. Mutation-checked and confirmed -- neutering
        // `local.allows_new` inside `admit_dispatch` leaves this green. The
        // assertion is kept because losing dispatch is part of the invariant, but
        // it does NOT fence that particular read, and claiming otherwise would be
        // the shadowing this test exists to describe.
        assert!(
            held_permit.admit_dispatch().is_none(),
            "a permit acquired before the suspension must not still admit dispatch \
             after it"
        );
        assert!(
            harness.admission.membership_refused(),
            "a suspended node must report membership as refused"
        );

        // And all of them come back together. A capability that stays dark after
        // the grant is restored is the same defect mirrored.
        let restored = harness
            .admission
            .local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
                device_class: None,
                gone_from_account: false,
            })
            .expect("restoring membership advances a generation");
        assert!(inbound_permit(restored), "inbound permit after restore");
        assert!(outbound_facts(), "outbound facts after restore");
        assert!(exact_session(), "exact session after restore");
        assert!(
            harness
                .admission
                .inbound_permit_with_local_generation(
                    snapshot.session_generation,
                    snapshot.authority_generation,
                    restored,
                )
                .and_then(|permit| permit.admit_dispatch())
                .is_some(),
            "dispatch after restore"
        );
        assert!(
            !harness.admission.membership_refused(),
            "membership must not read as refused after the restore"
        );

        harness.cleanup();
    }
    /// Fence every term of the PURE-FACTS conjunction individually.
    ///
    /// Fourth of the sibling conjunctions, and the one on the ORIGIN side: it
    /// decides whether this daemon's own outbound call may resolve session facts
    /// at all. Only the session fence was covered -- the other three were reached
    /// through it by a single quiescence test, so the sweep found 1 of 4.
    ///
    /// The gap that matters is the pair the outbound path relies on. A call whose
    /// facts resolve after our own membership has been suspended, or after the
    /// peer has been tombstoned, is a request sent under authority that no longer
    /// holds -- the outbound twin of admitting an inbound call, and unlike the
    /// inbound gates there is no second checkpoint behind it.
    #[cfg(test)]
    #[tokio::test]
    async fn pure_facts_fences_each_term_of_its_conjunction() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        drop(session);

        let resolves = || harness.admission.pure_facts().is_some();

        // Positive control: without it every refusal below is satisfied by an
        // authority that resolves nothing.
        assert!(
            resolves(),
            "the unmodified authority must resolve pure facts, or no refusal below \
             means anything"
        );

        // The two peer-state flags, each set and restored, with the re-resolve
        // proving the other three terms stayed satisfied.
        type StateFlag = (&'static str, fn(&mut PeerAdmissionState, bool));
        let flags: [StateFlag; 2] = [
            ("tombstoned", |s, v| s.tombstoned = v),
            ("membership_latched", |s, v| s.membership_latched = v),
        ];
        for (name, set) in flags {
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                true,
            );
            assert!(
                !resolves(),
                "pure facts must not resolve when `{name}` alone is unsatisfied"
            );
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                false,
            );
            assert!(
                resolves(),
                "clearing `{name}` must resolve again -- otherwise the refusal above \
                 came from some OTHER unsatisfied term and proved nothing"
            );
        }

        // The local membership gate: this node's own org standing, a different
        // authority from the peer flags above. This conjunction reads no local
        // generation, so the downgrade is the only thing under test.
        harness
            .admission
            .local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                    device_class: None,
                    gone_from_account: false,
                },
                false,
            )
            .expect("the local membership downgrade advances a generation");
        assert!(
            !resolves(),
            "pure facts must not resolve once this node's own membership stops \
             admitting new work -- an outbound call resolved here would be sent \
             under authority that no longer holds"
        );

        // Restore strictly newer on both monotonic axes: an entry carrying
        // `membership_epoch: None` over `Some(9)` is SILENTLY refused as stale
        // (`None < Some(_)`) and returns the unchanged generation, which would
        // leave the gate shut and fail the final case for the wrong reason.
        harness
            .admission
            .local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
                device_class: None,
                gone_from_account: false,
            })
            .expect("restoring local membership advances a generation");
        assert!(resolves(), "restored local membership must resolve again");

        // The session fence is one-way, so it runs last and carries no restore.
        // This is the one term the existing quiescence test already covered.
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session
            .as_ref()
            .expect("the harness installed a session")
            .fence
            .cancel();
        assert!(
            !resolves(),
            "a cancelled session fence must stop pure facts resolving"
        );

        harness.cleanup();
    }
    /// Fence every term of the EXACT-SESSION conjunction individually.
    ///
    /// Third of the three sibling conjunctions found by the same effect-deletion
    /// sweep, and the last still unfenced: all six terms were individually
    /// neuterable with the whole workspace green.
    ///
    /// Lower stakes than the two admission gates -- this one decides whether an
    /// ORIGIN watermark frame is published on an exact session after a mutating
    /// settle, not whether a peer's call is admitted. But its mutation-gate term
    /// appears in no other conjunction, so nothing else can shadow-cover it, and
    /// a watermark published on a session whose gate has closed is a frame sent
    /// under authority that no longer holds.
    #[cfg(test)]
    #[tokio::test]
    async fn current_exact_session_fences_each_term_of_its_conjunction() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let generation = harness.admission.authority_snapshot().session_generation;
        drop(session);

        let exact = || {
            harness
                .admission
                .current_exact_session(generation)
                .is_some()
        };

        // Positive control: without it every refusal below is satisfied by an
        // authority that resolves nothing.
        assert!(
            exact(),
            "the unmodified authority must resolve an exact session, or no refusal \
             below means anything"
        );

        // A generation that does not match the installed session, which is the
        // only term expressible through the argument rather than through state.
        assert!(
            harness
                .admission
                .current_exact_session(generation.wrapping_add(1))
                .is_none(),
            "a superseded generation alone must refuse the exact session"
        );

        // State flags, each set and restored, with the re-resolve proving the
        // other five terms stayed satisfied.
        type StateFlag = (&'static str, fn(&mut PeerAdmissionState, bool));
        let flags: [StateFlag; 2] = [
            ("tombstoned", |s, v| s.tombstoned = v),
            ("membership_latched", |s, v| s.membership_latched = v),
        ];
        for (name, set) in flags {
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                true,
            );
            assert!(
                !exact(),
                "the exact session must refuse when `{name}` alone is unsatisfied"
            );
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                false,
            );
            assert!(
                exact(),
                "clearing `{name}` must resolve again -- otherwise the refusal above \
                 came from some OTHER unsatisfied term and proved nothing"
            );
        }

        // The mutation gate. Unique to this conjunction, so no other test can
        // reach it incidentally.
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .gate = MutationGateState::Closed("drained for the test".into());
        assert!(
            !exact(),
            "a closed mutation gate alone must refuse the exact session"
        );
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .gate = MutationGateState::Open;
        assert!(exact(), "reopening the mutation gate must resolve again");

        // The local membership gate, a separate authority. This conjunction does
        // NOT read a local generation, so unlike the two admission gates the
        // downgrade is the only thing under test here.
        harness
            .admission
            .local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                    device_class: None,
                    gone_from_account: false,
                },
                false,
            )
            .expect("the local membership downgrade advances a generation");
        assert!(
            !exact(),
            "a local membership that no longer admits new work must refuse"
        );

        // Restore strictly newer on both monotonic axes: an entry carrying
        // `membership_epoch: None` over `Some(9)` is SILENTLY refused as stale
        // (`None < Some(_)`) and returns the unchanged generation, which would
        // leave the gate shut and fail the final case for the wrong reason.
        harness
            .admission
            .local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
                device_class: None,
                gone_from_account: false,
            })
            .expect("restoring local membership advances a generation");
        assert!(exact(), "restored local membership must resolve again");

        // The session fence is one-way, so it runs last and carries no restore.
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session
            .as_ref()
            .expect("the harness installed a session")
            .fence
            .cancel();
        assert!(
            !exact(),
            "a cancelled session fence must refuse the exact session"
        );

        harness.cleanup();
    }
    /// Fence every term of the INBOUND PERMIT conjunction individually.
    ///
    /// This is the sibling of the final-start fence below, and the same
    /// effect-deletion sweep found the same shape here: replacing any single
    /// term so the guard never fires left 8 of 9 undetected. It is the FIRST
    /// gate on an inbound call (`runtime.rs` peer-session receive path), where
    /// final-start is the last, so a term unfenced here admits work that the
    /// later gate may then wave through on a snapshot this permit produced.
    ///
    /// `membership_latched` is independently fenceable here, unlike in
    /// final-start where `effective_verified_locked` implies it -- this
    /// conjunction does not consult effective-verified at all.
    #[cfg(test)]
    #[tokio::test]
    async fn inbound_permit_fences_each_term_of_its_conjunction() {
        let mut harness = Harness::new(&[]).await;
        // The session is held only so the authority has one installed; this
        // conjunction reads it through the admission state rather than directly.
        let (_session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let base = harness.admission.authority_snapshot();
        let local_generation = harness.admission.local_membership.gate().generation;

        let permits = |snapshot: &DispatchAuthoritySnapshot, local_gen: u64| {
            harness
                .admission
                .inbound_permit_with_local_generation(
                    snapshot.session_generation,
                    snapshot.authority_generation,
                    local_gen,
                )
                .is_some()
        };

        // Positive control: without it every refusal below is satisfied by an
        // authority that refuses everything.
        assert!(
            permits(&base, local_generation),
            "the unmodified authority must permit, or no refusal below means anything"
        );

        // The generation terms, each drifted alone.
        let mut drifted = base.clone();
        drifted.authority_generation = drifted.authority_generation.wrapping_add(1);
        assert!(
            !permits(&drifted, local_generation),
            "a drifted authority generation alone must refuse the permit"
        );

        let mut drifted = base.clone();
        drifted.session_generation = drifted.session_generation.wrapping_add(1);
        assert!(
            !permits(&drifted, local_generation),
            "a drifted session generation alone must refuse the permit"
        );

        assert!(
            !permits(&base, local_generation.wrapping_add(1)),
            "a drifted local membership generation alone must refuse the permit"
        );

        // The state flags, each set and restored, with the re-permit proving the
        // other eight terms stayed satisfied.
        type StateFlag = (&'static str, fn(&mut PeerAdmissionState, bool));
        let flags: [StateFlag; 3] = [
            ("tombstoned", |s, v| s.tombstoned = v),
            ("membership_latched", |s, v| s.membership_latched = v),
            ("exposure_indeterminate", |s, v| {
                s.exposure_indeterminate = v
            }),
        ];
        for (name, set) in flags {
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                true,
            );
            assert!(
                !permits(&base, local_generation),
                "the permit must refuse when `{name}` alone is unsatisfied"
            );
            set(
                &mut harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned"),
                false,
            );
            assert!(
                permits(&base, local_generation),
                "clearing `{name}` must re-permit -- otherwise the refusal above \
                 came from some OTHER unsatisfied term and proved nothing"
            );
        }

        // The local membership gate, a different authority from the flags above.
        // The permit call carries the POST-downgrade generation so that
        // `allows_new` is the only unsatisfied term rather than generation drift.
        let latched = harness
            .admission
            .local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                    device_class: None,
                    gone_from_account: false,
                },
                false,
            )
            .expect("the local membership downgrade advances a generation");
        assert!(
            !permits(&base, latched),
            "the permit must refuse once local org membership stops admitting new \
             work, with the CURRENT local generation so that `allows_new` is the \
             only unsatisfied term"
        );

        // Restore, strictly newer on both monotonic axes: an entry carrying
        // `membership_epoch: None` over `Some(9)` is SILENTLY refused as stale
        // (`None < Some(_)`) and returns the unchanged generation, which would
        // leave the gate shut and fail the cases below for the wrong reason.
        let restored = harness
            .admission
            .local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
                device_class: None,
                gone_from_account: false,
            })
            .expect("restoring local membership advances a generation");
        assert!(
            permits(&base, restored),
            "local membership restored, so the conjunction permits again"
        );

        // The two cancellation terms. Both are one-way, so testing one leaves the
        // other permanently unsatisfied and its own case would prove nothing --
        // the first sweep of this test caught exactly that, with the tombstone
        // token surviving because the session fence had already been cancelled.
        // The token is restored by REPLACEMENT rather than by clearing, which is
        // what production does when membership recovers.
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstone_token
            .cancel();
        assert!(
            !permits(&base, restored),
            "the permit must refuse once the tombstone token is cancelled"
        );
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstone_token = CancellationToken::new();
        assert!(
            permits(&base, restored),
            "a fresh tombstone token must re-permit -- otherwise the refusal above \
             came from some OTHER term"
        );

        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session
            .as_ref()
            .expect("the harness installed a session")
            .fence
            .cancel();
        assert!(
            !permits(&base, restored),
            "the permit must refuse once the session fence is cancelled"
        );

        harness.cleanup();
    }
    /// Fence EVERY term of the final-start conjunction individually.
    ///
    /// This is the admission gate: the last point at which a peer's call is
    /// checked against current authority before it dispatches. It is a ten-term
    /// conjunction, and COVERAGE OF A CONJUNCTION IS NOT COVERAGE OF ITS TERMS --
    /// the existing tests reach it through whichever term happens to trip first,
    /// so every other term is standing behind that one. Effect-deletion proved
    /// it: replacing ANY of the ten with `false`, one at a time, left the entire
    /// workspace green. Ten independently deletable terms on the security fence.
    ///
    /// The shape that fixes it is one case per term, each flipping ONLY its own
    /// term with all nine others satisfied, so the guard under test is the one
    /// that refuses. The restore-and-readmit assertion after each case is what
    /// proves that: if the rest of the conjunction were not satisfied, the
    /// readmit would fail and the refusal above it would have proved nothing.
    #[cfg(test)]
    #[tokio::test]
    async fn final_start_fences_each_term_of_the_admission_conjunction() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let snapshot = harness.admission.authority_snapshot();

        let admits = |snapshot: &DispatchAuthoritySnapshot| {
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Tool,
                    "remote",
                    "mutate",
                    snapshot,
                )
                .is_some()
        };

        // The positive control. Without it every refusal below is satisfied by an
        // authority that refuses everything.
        assert!(
            admits(&snapshot),
            "the unmodified authority must admit, or no refusal below means anything"
        );

        // Terms carried on the durable admission state. Each is set, checked, and
        // restored, with the readmit proving the other nine stayed satisfied.
        type StateTerm = (
            &'static str,
            fn(&mut PeerAdmissionState),
            fn(&mut PeerAdmissionState),
        );
        let state_terms: [StateTerm; 5] = [
            (
                "tombstoned",
                |s| s.tombstoned = true,
                |s| s.tombstoned = false,
            ),
            (
                "membership_latched",
                |s| s.membership_latched = true,
                |s| s.membership_latched = false,
            ),
            (
                "exposure_indeterminate",
                |s| s.exposure_indeterminate = true,
                |s| s.exposure_indeterminate = false,
            ),
            (
                "authority_generation drift",
                |s| s.authority_generation = s.authority_generation.wrapping_add(1),
                |s| s.authority_generation = s.authority_generation.wrapping_sub(1),
            ),
            ("effective_verified", |s| s.roster_entry = None, |_| {}),
        ];

        for (name, break_term, restore_term) in state_terms {
            let saved = {
                let mut state = harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned");
                let saved = state.roster_entry.clone();
                break_term(&mut state);
                saved
            };
            assert!(
                !admits(&snapshot),
                "final start must refuse when `{name}` alone is unsatisfied"
            );
            {
                let mut state = harness
                    .admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned");
                restore_term(&mut state);
                state.roster_entry = saved;
            }
            assert!(
                admits(&snapshot),
                "restoring `{name}` must readmit -- otherwise the refusal above \
                 was produced by some OTHER unsatisfied term and proved nothing"
            );
        }

        // The snapshot-side indeterminate flag is a separate term from the state
        // one: a caller holding a snapshot taken during an indeterminate window
        // must be refused even after the authority itself recovers.
        let mut stale = snapshot.clone();
        stale.exposure_indeterminate = true;
        assert!(
            !admits(&stale),
            "final start must refuse a snapshot taken while exposure was indeterminate"
        );

        // A snapshot whose session generation no longer matches the installed
        // session: the session-validity term, independent of every flag above.
        let mut stale = snapshot.clone();
        stale.session_generation = stale.session_generation.wrapping_add(1);
        assert!(
            !admits(&stale),
            "final start must refuse a snapshot from a superseded session"
        );

        // The local-membership generation term, which fences a snapshot taken
        // before a local membership change even when the gate still allows new
        // sessions.
        let mut stale = snapshot.clone();
        stale.local_membership_generation = stale.local_membership_generation.wrapping_add(1);
        assert!(
            !admits(&stale),
            "final start must refuse a snapshot from a superseded local membership generation"
        );

        // The LOCAL membership gate, which is a different authority from every
        // term above: those live on this peer's admission state, this one is the
        // node's own org standing. `latch_downgrade` publishes a non-verified
        // entry, which clears `allows_new` on the shared authority.
        //
        // The snapshot carries the POST-downgrade generation deliberately, so
        // the generation term is satisfied and `allows_new` is the only term
        // left to refuse. Without that, this case would be fenced by generation
        // drift and would prove nothing about the gate itself.
        let local_membership = Arc::clone(&harness.admission.local_membership);
        let latched = local_membership
            .latch_downgrade(
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    roster_version: 9,
                    device_epoch: 1,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(9),
                    grant_ref: Some("grant-9".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-9".into()),
                    resync_required: false,
                    device_class: None,
                    gone_from_account: false,
                },
                false,
            )
            .expect("the local membership downgrade advances a generation");
        let mut after_downgrade = snapshot.clone();
        after_downgrade.local_membership_generation = latched;
        assert!(
            !admits(&after_downgrade),
            "final start must refuse once local org membership no longer admits \
             new work, with a snapshot carrying the CURRENT local generation so \
             that `allows_new` is the only unsatisfied term"
        );

        // Restore local membership, both to prove the refusal above was the gate
        // rather than something incidental, and to leave a satisfied conjunction
        // for the final case.
        //
        // The restore must be strictly NEWER on both monotonic axes. A restore
        // carrying `membership_epoch: None` is silently refused as stale, because
        // `None < Some(9)` under Option ordering, and the publish then returns the
        // unchanged generation rather than an error -- so the gate would stay shut
        // and the final case below would fail for a reason that has nothing to do
        // with the tombstone token.
        let restored_generation = local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 10,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(10),
                grant_ref: Some("grant-10".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-10".into()),
                resync_required: false,
                device_class: None,
                gone_from_account: false,
            })
            .expect("restoring local membership advances a generation");
        let mut restored = snapshot.clone();
        restored.local_membership_generation = restored_generation;

        // The cancelled-tombstone-token term. Cancellation is one-way, so this
        // case runs last and carries no readmit.
        assert!(
            admits(&restored),
            "local membership restored, so the conjunction admits again before \
             the final case"
        );
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstone_token
            .cancel();
        assert!(
            !admits(&restored),
            "final start must refuse once the tombstone token is cancelled"
        );

        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn final_start_full_conjunction_rejects_current_capability_with_matching_generation() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let snapshot = harness.admission.authority_snapshot();
        {
            let mut state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            // This models the fail-closed in-memory narrowing window. The
            // capability changes before its generation is published, so the
            // membership check must not be the only final-start predicate.
            state.org_grant_exposure = Some(Vec::new().into());
            assert_eq!(state.authority_generation, snapshot.authority_generation);
        }
        assert!(
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Tool,
                    "remote",
                    "mutate",
                    &snapshot,
                )
                .is_none(),
            "final-start must re-read capability membership, not reuse the captured snapshot"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn inbound_permit_fences_a_stale_authority_generation() {
        let harness = Harness::new(&[]).await;
        let snapshot = harness.admission.authority_snapshot();
        let permit = harness
            .admission
            .inbound_permit(snapshot.session_generation, snapshot.authority_generation)
            .expect("the original authority admits the call");
        assert!(harness
            .admission
            .publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 9)));
        assert!(
            permit.admit_dispatch().is_none(),
            "the early dispatch permit must reject a stale authority generation"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn org_grant_only_module_is_admitted_by_the_production_forwarder() {
        let harness = Harness::new(&[]).await;
        let own_key = DeviceKeypair::generate().expect("test key generation");
        let peer_profile = Profile::parse(
            &format!(
                r#"{{
                    "device_key_path": "/tmp/fed-test.key",
                    "expose_profiles": {{"empty": {{"expose": []}}}},
                    "peers": [{{
                        "name": "org-only-peer",
                        "public_key_hex": "{}",
                        "expose_profile": "empty",
                        "bind_identity": {{"project_root":".","session":"s"}}
                    }}]
                }}"#,
                harness.peer_public.to_hex()
            ),
            own_key.public(),
        )
        .expect("org-only peer profile parses");
        let peer = peer_profile
            .peers
            .into_iter()
            .next()
            .expect("profile contains one peer");
        let exposure = vec![ExposeEntry::Tool {
            module: "org-only".to_string(),
            tool: "read".to_string(),
        }];
        assert!(harness
            .admission
            .set_org_grant_exposure(Some(exposure), ExposureProvenance::OrgGrant,));
        let dispatch = Arc::new(CountingPureDispatch {
            calls: AtomicUsize::new(0),
        });
        let (out, mut incoming) = mpsc::channel(2);
        let forwarder = Forwarder::with_execution_budget_and_authority(
            Arc::clone(&dispatch),
            Arc::new(RingAdmission::new()),
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            ExecutionBudget::new(1),
            Duration::from_secs(30),
            false,
            u64::MAX,
            Some(Arc::clone(&harness.admission)),
            crate::forwarder::test_catalog_watch(),
            out,
        );
        forwarder
            .on_call(
                &peer,
                InboundCall {
                    on_behalf_of: None,
                    origin: None,
                    peer_call_origin_v1: false,
                    effect: EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: 91_001,
                    },
                    module: "org-only".to_string(),
                    surface: CallSurface::Tool,
                    mutating: None,
                    confirmed_watermark: None,
                    peer_mgmt_v1: false,
                    authority_snapshot: harness.admission.authority_snapshot(),
                    deadline_ms: 5_000,
                    framed: false,
                    body: br#"{"name":"read","arguments":{}}"#.to_vec(),
                },
            )
            .await;
        assert_eq!(
            incoming.recv().await.expect("forwarder response").kind,
            "response"
        );
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
        forwarder.shutdown();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn hard_capacity_stays_drained_when_no_body_is_compactable() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        harness
            .admission
            .configure_origin_send_log_capacity_for_test(100, 60, 10);
        {
            let mut state = harness.admission.state.lock().unwrap();
            state.origin_send_log.recorded_body_bytes = 100;
            assert_eq!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy)
            );
        }
        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission,)
                .await
        );
        assert!(
            harness
                .admission
                .state
                .lock()
                .unwrap()
                .origin_send_log
                .drained
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn send_log_capacity_snapshot_uses_logical_body_bytes() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 77_002,
        };
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &harness.negotiated.peer_ledger_epoch,
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", b"logical")
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        assert_eq!(
            harness
                .store
                .send_log_capacity_snapshot(&harness.peer_fp)
                .unwrap()
                .recorded_body_bytes,
            7
        );
        let compacted = harness
            .store
            .send_log_compact(&harness.peer_fp, &harness.negotiated.peer_ledger_epoch, 1)
            .unwrap();
        assert_eq!(compacted.released_body_bytes, 7);
        assert_eq!(
            harness
                .store
                .send_log_capacity_snapshot(&harness.peer_fp)
                .unwrap()
                .recorded_body_bytes,
            0,
            "NULLing a body releases logical capacity without a SQLite VACUUM"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn claims_origin_uses_full_route_handle_and_daemon_stamp_not_harness() {
        use subc_client_rs::{ModuleHandler, RouteBindRequest, RouteHandle};
        use subc_protocol::{
            scope::{ScopeAttributes, ScopeKind, ScopeStamp},
            Principal, RouteTarget,
        };
        let mut harness = Harness::new_with_phone_hello(
            &["mgmt-v1", "on-behalf-v1"],
            false,
            PhoneHello::Params(params(
                "peer",
                INC_B,
                &["effects-v1", "mgmt-v1", "on-behalf-v1"],
                60_000,
            )),
        )
        .await;
        let handler = harness.provider_handler(30_000);
        let stamp = ScopeStamp::new(
            Principal::Reserved {
                module_id: "prefrontal".into(),
            },
            "head",
            1,
            ScopeKind::Head,
        )
        .with_owner_authorized(true)
        .with_attributes(
            ScopeAttributes::new()
                .with_agent_id(Some("sage".into()))
                .with_delegates(true),
        );
        let old = RouteHandle::detached(7, 1);
        let new = RouteHandle::detached(7, 2);
        let bind = |handle| {
            RouteBindRequest::new(
                handle,
                RouteTarget::ToolProvider {
                    module_id: "fed:peer:remote".into(),
                },
                subc_protocol::BindIdentity::new("agent:sage", "forged-session"),
            )
        };
        handler.on_bind(&bind(old).with_scope(stamp)).await;
        handler.on_bind(&bind(new)).await;
        assert_eq!(
            handler
                .route_claims
                .lock()
                .unwrap().entries
                .get(&old)
                .unwrap()
                .claim
                .as_ref()
                .unwrap()
                .wire(),
            serde_json::json!({"kind":"agent","agent_id":"sage"})
        );
        assert!(handler
            .route_claims
            .lock()
            .unwrap().entries
            .get(&new)
            .unwrap()
            .claim
            .is_none());
        let pump = harness.spawn_origin_pump();
        let claimed_call = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_attested_request(
                        old,
                        CancellationToken::new(),
                        serde_json::to_vec(&serde_json::json!({"name":"pure","arguments":{}})).unwrap(),
                    )
                    .await
            }
        });
        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let FedHeader::Call {
            effect,
            on_behalf_of,
            ..
        } = frame.header
        else {
            panic!("expected call")
        };
        assert_eq!(
            on_behalf_of,
            Some(serde_json::json!({"kind":"agent","agent_id":"sage"}))
        );
        harness
            .send_terminal(&effect, "response", b"ok".to_vec())
            .await;
        assert!(matches!(
            claimed_call.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(_)
        ));
        // Clearing a stale route is independent of the vault-caller lock.
        let _ = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = handler.vault_callers.lock().unwrap();
                    panic!("poison vault fixture");
                })
                .join()
        });
        handler.on_route_gone(&old).await;
        assert!(!handler.route_claims.lock().unwrap().entries.contains_key(&old));
        assert!(handler.route_claims.lock().unwrap().entries.contains_key(&new));
        // Use a non-vault request under the replacement handle. No stamp means
        // the convincing harness cannot manufacture a remote agent claim.
        let call = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_attested_request(
                        new,
                        CancellationToken::new(),
                        serde_json::to_vec(&serde_json::json!({"name":"pure","arguments":{}})).unwrap(),
                    )
                    .await
            }
        });
        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let FedHeader::Call {
            effect,
            on_behalf_of,
            ..
        } = frame.header
        else {
            panic!("expected call")
        };
        assert!(on_behalf_of.is_none());
        harness
            .send_terminal(&effect, "response", b"ok".to_vec())
            .await;
        assert!(matches!(
            call.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(_)
        ));
        pump.abort();
        harness.cleanup();
    }

    #[tokio::test]
    async fn claims_origin_old_receiver_strips_agent_and_worker_but_refuses_flow_and_run() {
        use subc_client_rs::{ModuleHandler, RouteBindRequest, RouteHandle};
        use subc_protocol::{
            scope::{ScopeAttributes, ScopeKind, ScopeStamp},
            Principal, RouteTarget,
        };
        let mut harness = Harness::new(&["effects-v1", "mgmt-v1"]).await;
        let handler = harness.provider_handler(30_000);
        let pump = harness.spawn_origin_pump();
        let claims = [
            serde_json::json!({"kind":"agent","agent_id":"sage"}),
            serde_json::json!({"kind":"worker","owner_module_id":"prefrontal","worker_ref":"a".repeat(64)}),
            serde_json::json!({"kind":"flow","flow_id":"digest","flow_version":1,"flow_install_id":"install","flow_code_hash":"a".repeat(64)}),
            serde_json::json!({"kind":"run","agent_id":"sage"}),
        ];
        for (index, claim) in claims.into_iter().enumerate() {
            let route = RouteHandle::detached(8, index as u32 + 1);
            let kind = if index == 1 {
                ScopeKind::Worker
            } else {
                ScopeKind::Head
            };
            let attributes = match index {
                2 => ScopeAttributes::new()
                    .with_flow_id(Some("digest".into()))
                    .with_flow_version(Some(1))
                    .with_flow_install_id(Some("install".into()))
                    .with_flow_code_hash(Some("a".repeat(64))),
                3 => ScopeAttributes::new()
                    .with_agent_id(Some("sage".into()))
                    .with_run_id(Some("run".into())),
                _ => ScopeAttributes::new()
                    .with_agent_id(Some("sage".into()))
                    .with_delegates(true),
            };
            handler
                .on_bind(
                    &RouteBindRequest::new(
                        route,
                        RouteTarget::ToolProvider {
                            module_id: "fed:peer:remote".into(),
                        },
                        subc_protocol::BindIdentity::new("stub", "stub"),
                    )
                    .with_scope(
                        ScopeStamp::new(
                            Principal::Reserved {
                                module_id: "prefrontal".into(),
                            },
                            "head",
                            1,
                            kind,
                        )
                        .with_owner_authorized(true)
                        .with_attributes(attributes),
                    ),
                )
                .await;
            assert_eq!(
                handler
                    .route_claims
                    .lock()
                    .unwrap().entries
                    .get(&route)
                    .unwrap()
                    .claim
                    .as_ref()
                    .unwrap()
                    .wire()["kind"],
                claim["kind"]
            );
            let call = tokio::spawn({
                let handler = Arc::clone(&handler);
                async move {
                    handler
                        .handle_attested_request(
                            route,
                            CancellationToken::new(),
                            serde_json::to_vec(&serde_json::json!({"name":"mutate","arguments":{}}))
                                .unwrap(),
                        )
                        .await
                }
            });
            if index < 2 {
                let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
                let FedHeader::Call {
                    effect,
                    on_behalf_of,
                    ..
                } = frame.header
                else {
                    panic!("expected call")
                };
                assert!(on_behalf_of.is_none());
                harness
                    .send_terminal(&effect, "response", b"ok".to_vec())
                    .await;
                assert!(matches!(
                    call.await.unwrap(),
                    subc_client_rs::HandlerOutcome::Response(_)
                ));
            } else {
                let subc_client_rs::HandlerOutcome::Error { code, message } = call.await.unwrap()
                else {
                    panic!("expected unsupported claim")
                };
                assert_eq!(code, "fed_claim_unsupported");
                assert!(!message.contains("effect:"));
                assert!(harness.no_call_for(Duration::from_millis(40)).await);
            }
        }
        pump.abort();
        harness.cleanup();
    }

    #[test]
    fn claims_origin_disposition_never_calls_mismatch_not_sent() {
        let effect = EffectRef {
            incarnation: INC_B.into(),
            seq: 1,
        };
        for (code, expected) in [
            (
                "fed_claim_unsupported",
                LedgeredTerminalDisposition::NotSent,
            ),
            ("fed_claim_mismatch", LedgeredTerminalDisposition::Ambiguous),
        ] {
            let terminal = OutboundTerminal {
                binary: false,
                kind: CallFrameKind::Error,
                body: serde_json::to_vec(&serde_json::json!({"code":code,"message":"claim refused"}))
                    .unwrap(),
                body_omitted: false,
            };
            assert_eq!(
                ReexportHandler::ledgered_terminal_disposition(&effect, &terminal),
                expected
            );
        }
    }
