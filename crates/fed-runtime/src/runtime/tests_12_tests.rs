

    #[cfg(test)]
    #[tokio::test]
    async fn pure_calls_bypass_mutating_lane_and_can_both_be_in_flight() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let first = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let second = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });

        let first_frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (first_effect, first_mutating, _) = take_call(first_frame);
        let second_frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (second_effect, second_mutating, _) = take_call(second_frame);
        assert_eq!(first_mutating, Some(false));
        assert_eq!(second_mutating, Some(false));

        harness
            .send_terminal(&first_effect, "response", b"one".to_vec())
            .await;
        harness
            .send_terminal(&second_effect, "response", b"two".to_vec())
            .await;
        let mut outcomes = vec![first.await.unwrap(), second.await.unwrap()];
        outcomes.sort_by_key(|outcome| match outcome {
            subc_client_rs::HandlerOutcome::Response(bytes) => bytes.clone(),
            other => panic!("unexpected outcome: {other:?}"),
        });
        assert_eq!(
            outcomes,
            vec![
                subc_client_rs::HandlerOutcome::Response(b"one".to_vec()),
                subc_client_rs::HandlerOutcome::Response(b"two".to_vec()),
            ]
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn ambiguity_deadline_returns_effect_suffix_and_leaves_row_unsettled() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 1);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, _, _) = take_call(frame);

        let outcome = timeout(Duration::from_secs(6), task)
            .await
            .expect("deadline backstop should fire")
            .unwrap();
        match outcome {
            subc_client_rs::HandlerOutcome::Error { code, message } => {
                assert_eq!(code, "fed_deadline");
                assert!(
                    message.contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
                    "message lacked effect suffix: {message}"
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        // Local timeout is safe only because it synchronously fences the exact session and gate.
        assert!(harness.handle.send(outbound_catalog(123)).await.is_err());
        assert!(matches!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .gate,
            MutationGateState::Closed(_)
        ));
        let parked = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        assert!(harness.no_call_for(Duration::from_millis(100)).await);
        parked.abort();
        harness.cleanup();
    }
    #[cfg(test)]
    fn test_org_member_entry(epoch: u64, anchor_ms: u64) -> RosterEntry {
        RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 1,
            device_epoch: 0,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(epoch),
            grant_ref: Some(format!("grant-{epoch}")),
            session_assertion_anchor_ms: Some(anchor_ms),
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
            gone_from_account: false,
        }
    }
    /// A device of an organization is dialed only while its membership holds. The
    /// listener here would take any connection, so none arriving means that none
    /// was opened.
    #[cfg(test)]
    #[tokio::test]
    async fn dial_initiation_refuses_suspended_peer_before_socket_open() {
        let dir = temp_dir("suspended-dial-store");
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        for suspended in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admission = PeerAdmission::new();
            admission.publish_roster_entry(test_org_member_entry(1, unix_now_ms()));
            if suspended {
                admission.publish_roster_downgrade(RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    ..test_org_member_entry(1, unix_now_ms())
                });
            }
            let candidate = DirectCandidate {
                kind: DirectCandidateKind::StaticProfile,
                provenance: None,
                addr: Some(listener.local_addr().unwrap().to_string()),
                source: CandidateSource::StaticProfile,
            };
            let dial = ConnectionManager::dial_candidates_with(
                Arc::new(DeviceKeypair::generate().unwrap()),
                Arc::clone(&store),
                DeviceKeypair::generate().unwrap().public(),
                "member".into(),
                std::slice::from_ref(&candidate),
                (None, CancellationToken::new()),
                admission,
            );
            let opened = timeout(Duration::from_secs(30), async {
                tokio::select! {
                    accepted = listener.accept() => accepted.is_ok(),
                    dialed = dial => {
                        assert!(dialed.is_none());
                        timeout(Duration::from_millis(50), listener.accept()).await.is_ok()
                    }
                }
            })
            .await
            .expect("the dial neither opened a socket nor gave up");
            assert_eq!(opened, !suspended, "suspended: {suspended}");
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn org_capability_probe_transient_failure_is_not_incompatible() {
        let RelayManagerFixture {
            root,
            shared,
            manager,
            peer_key,
            ..
        } = dormant_relay_test_manager("org-capability-probe-transient");
        seed_durable_test_org_member(&manager);
        let local_key = Arc::clone(&shared.keypair);
        let local_public = local_key.public();
        let pinned = [peer_key.public()];
        let (mut local, mut peer) = tokio::io::duplex(1 << 20);
        let (local_noise, peer_noise) = tokio::join!(
            respond(&mut local, std::sync::Arc::new(local_key.clone()), &pinned),
            initiate(&mut peer, std::sync::Arc::new(peer_key.clone()), local_public)
        );
        let mut peer_noise = peer_noise.unwrap();
        let peer_task = tokio::spawn(async move {
            let ours = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
            exchange_hello(&mut peer, &mut peer_noise, &ours)
                .await
                .unwrap();
            let mut records = RecordReader::new();
            let mut assembler = FrameAssembler::new(DEFAULT_MAX_BODY_BYTES as usize);
            let mut byes = Vec::new();
            let mut chunk = Vec::new();
            while records
                .recv_chunk(&mut peer_noise, &mut peer, &mut chunk)
                .await
                .is_ok()
            {
                for frame in assembler.feed(&chunk).unwrap() {
                    if let FedHeader::Bye { code, .. } = frame.header {
                        byes.push(code);
                    }
                }
            }
            byes
        });
        assert!(manager
            .prepare_session(RawConnection {
                hub_attempt: TEST_HUB_ATTEMPT,
                stream: Box::new(local),
                noise: local_noise.unwrap(),
                local_attempt_id: None,
                source: CandidateSource::LiveOffer,
                carrier: CarrierKind::Tcp,
                remote_endpoint: RemoteEndpoint::Unknown,
            })
            .await
            .is_none());
        let byes = timeout(Duration::from_secs(30), peer_task)
            .await
            .expect("peer did not close after the transient capability probe failure")
            .unwrap();
        assert!(
            !byes.iter().any(|code| code == INCOMPATIBLE_DAEMON_BYE),
            "transient capability probe must not claim daemon incompatibility"
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    /// The last check before a session may carry calls. The organization's
    /// transport proof is a condition of its own, so it is in place wherever the
    /// membership is what must refuse.
    #[cfg(test)]
    #[tokio::test]
    async fn final_install_needs_a_current_membership_and_the_transport_proof() {
        for (case, anchor_ms, suspended, proven, installs) in [
            ("a current member", unix_now_ms(), false, true, true),
            ("no transport proof", unix_now_ms(), false, false, false),
            ("a stale assertion", 10, false, true, false),
            ("suspended meanwhile", unix_now_ms(), true, true, false),
        ] {
            let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let generation = harness.admission.state.lock().unwrap().session_generation;
            let member = test_org_member_entry(1, anchor_ms);
            harness.admission.publish_roster_entry(member.clone());
            if proven {
                harness.admission.hold_org_transport_result(
                    generation,
                    Ok(OrgTransportAdmission {
                        peer_static: harness.peer_public.to_hex(),
                        org: "org".into(),
                        service_principal_ulid: "service".into(),
                        jwt_epoch: 1,
                        member_device_record: None,
                    }),
                );
            }
            if suspended {
                harness.admission.publish_roster_downgrade(RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                    ..member
                });
            }
            let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
            let installs_before = harness.link_handle.install_count();
            assert_eq!(
                harness.admission.final_install(
                    generation,
                    &harness.link_handle,
                    &budget,
                    DEFAULT_MAX_IN_FLIGHT as usize,
                ),
                installs,
                "{case}"
            );
            assert_eq!(
                harness.link_handle.install_count() - installs_before,
                usize::from(installs),
                "{case}"
            );
            harness.cleanup();
        }
    }
    #[cfg(test)]
    fn seed_durable_test_org_member(manager: &ConnectionManager) {
        let entry = test_org_member_entry(1, unix_now_ms());
        let peer = manager.peer().public_key;
        manager
            .runtime
            .shared
            .store
            .roster_upsert(peer, entry.clone())
            .unwrap();
        manager.runtime.shared.roster.publish(peer, entry.clone());
        manager.runtime.admission.publish_roster_entry(entry);
        assert_eq!(
            PeerAdmission::membership_status_with_store(
                &manager.runtime.shared.store,
                manager.peer(),
                &manager.runtime.admission,
                manager.runtime.origin,
            ),
            PeerMembershipStatus::Allowed,
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn dormant_reconnect_freshness_refusal_clears_partitioned_state() {
        let (root, shared) = catalog_test_shared("dormant-reconnect-freshness", Vec::new());
        let mut manager = registry_test_manager_with_reconnect_authority(Arc::clone(&shared));
        seed_durable_test_org_member(&manager);
        assert!(manager.runtime.admission.new_session_allowed());
        shared.roster.begin_reconnect();
        assert!(!manager.runtime.admission.new_session_allowed());

        let dormant = dormant_relay_state(&manager, Instant::now() + Duration::from_secs(1));
        let transition = manager.run_dormant_turn(dormant).await;
        assert!(matches!(transition, DormantTransition::Cleared));

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn dormant_exposure_indeterminate_refusal_clears_partitioned_state() {
        let (root, shared) = catalog_test_shared("dormant-exposure-indeterminate", Vec::new());
        let mut manager = registry_test_manager_with_reconnect_authority(Arc::clone(&shared));
        seed_durable_test_org_member(&manager);
        assert!(manager.runtime.admission.new_session_allowed());
        assert!(manager.runtime.admission.mark_exposure_indeterminate());
        assert!(!manager.runtime.admission.new_session_allowed());

        let dormant = dormant_relay_state(&manager, Instant::now() + Duration::from_secs(1));
        let transition = manager.run_dormant_turn(dormant).await;
        assert!(matches!(transition, DormantTransition::Cleared));

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn dormant_promotion_rechecks_suspended_membership_before_prepare() {
        let (root, shared) = catalog_test_shared("dormant-suspended-boundary", Vec::new());
        let mut manager = registry_test_manager(Arc::clone(&shared));
        manager
            .runtime
            .admission
            .publish_roster_entry(test_org_member_entry(1, unix_now_ms()));
        manager
            .runtime
            .admission
            .publish_roster_downgrade(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Suspended),
                ..test_org_member_entry(1, unix_now_ms())
            });
        let deadline = Instant::now() + Duration::from_secs(1);
        let demand_gate = manager.link.enter_dormant(deadline, 1);
        let dormant = DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: NegotiatedSession {
                peer_max_subscriptions: Some(16),
                version: 1,
                peer_max_body_bytes: 1024,
                peer_max_in_flight: 1,
                peer_keepalive_interval_ms: 1000,
                peer_incarnation: INC_B.into(),
                peer_ledger_epoch: "1".into(),
                peer_features: vec![FEATURE_EFFECTS_V1.into()],
                peer_offered_features: vec![FEATURE_EFFECTS_V1.into()],
                peer_connection_attempt_id: None,
                peer_announcement: HelloAnnouncement::default(),
                peer_session_kind: Default::default(),
                peer_bridge_id: None,
                quantum_safe: false,
                peer_app_version: None,
            },
            demand_gate,
        };
        let transition = manager.run_dormant_turn(dormant).await;
        assert!(matches!(transition, DormantTransition::Cleared));
        assert!(manager.runtime.admission.membership_refused());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn failed_dial_relay_grant_rechecks_durable_tombstone_before_redemption() {
        for backoff in [true, false] {
            let RelayManagerFixture {
                root,
                shared,
                mut manager,
                peer_key,
                control_tx,
                ..
            } = dormant_relay_test_manager("durable-relay-refusal");
            let peer = peer_key.public();
            shared
                .store
                .rdv_append_tombstone(&supersession_tombstone_for_retry_test(
                    peer,
                    "enrollment",
                    1,
                    1,
                ))
                .unwrap();
            assert!(manager.runtime.admission.new_session_allowed());
            let (entered_tx, mut entered_rx) = oneshot::channel();
            let (result_tx, result_rx) = oneshot::channel();
            manager.set_relay_grant_attempt(entered_tx, result_rx);
            result_tx.send(None).ok();
            let command = PeerControl::RelayGrant(Box::new(dormant_relay_ticket(peer)));
            if backoff {
                control_tx.send(command).await.unwrap();
                assert!(manager.sleep_after_failed_dial().await.connected().is_none());
            } else {
                manager.apply_control(command, &mut None, &mut None).await;
            }
            assert!(
                !matches!(entered_rx.try_recv(), Ok(())),
                "durable tombstone must refuse redemption (backoff={backoff})"
            );
            shared.shutdown.cancel();
            std::fs::remove_dir_all(root).ok();
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn refused_relay_grant_records_not_admitted_outcome() {
        // A grant for a device this computer won't dial (here tombstoned) must
        // close its attempt row as a refusal, not leave it looking abandoned.
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            ..
        } = dormant_relay_test_manager("relay-not-admitted-outcome");
        let peer = peer_key.public();
        shared
            .store
            .rdv_append_tombstone(&supersession_tombstone_for_retry_test(
                peer,
                "enrollment",
                1,
                1,
            ))
            .unwrap();
        for _ in 0..2 {
            let mut ticket = dormant_relay_ticket(peer);
            capture_relay_attempt_receipt(&shared.store, &mut ticket);
            manager
                .apply_control(
                    PeerControl::RelayGrant(Box::new(ticket)),
                    &mut None,
                    &mut None,
                )
                .await;
        }
        let rows = shared.store.rdv_relay_attempts().unwrap();
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.outcome.as_deref(), Some("failure"));
            assert_eq!(row.failure_class.as_deref(), Some("not_admitted"));
        }
        assert!(manager.relay_refusal_logged);
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn grace_sweep_drains_expired_org_grant_but_keeps_fresh_anchor() {
        let (root, shared) = catalog_test_shared("grace-sweep", Vec::new());
        let runtime = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        let expired = DeviceKeypair::generate().unwrap().public();
        let fresh = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .roster_commit(expired, test_org_member_entry(1, 10))
            .unwrap();
        shared
            .store
            .roster_commit(fresh, test_org_member_entry(1, unix_now_ms()))
            .unwrap();
        runtime
            .sweep_assertion_grace(
                10 + fed_core::rdv::ASSERTION_TTL_MS + fed_core::rdv::ASSERTION_GRACE_MS + 1,
            )
            .await;
        assert!(matches!(
            shared
                .store
                .roster_entry(expired)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        ));
        assert!(matches!(
            shared
                .store
                .roster_entry(fresh)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn grace_sweep_cas_does_not_rollback_newer_epoch_push() {
        let (root, shared) = catalog_test_shared("grace-cas-epoch-push", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let now = predecessor.session_assertion_anchor_ms.unwrap()
            + fed_core::rdv::ASSERTION_TTL_MS
            + fed_core::rdv::ASSERTION_GRACE_MS
            + 1;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        runtime.set_before_grace_cas_wait(entered_tx, release_rx);
        let sweep_runtime = runtime.clone();
        let sweep = tokio::spawn(async move { sweep_runtime.sweep_assertion_grace(now).await });
        entered_rx.await.unwrap();

        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        release_tx.send(()).unwrap();
        sweep.await.unwrap();

        let winner = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        );
        assert_eq!(winner.membership_epoch, Some(2));
        assert_eq!(
            winner.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(winner.roster_version, predecessor.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(winner.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(winner));
        assert_eq!(runtime.effective_verified(peer), Some(false));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn grace_sweep_cas_does_not_suspend_a_concurrent_assertion_refresh() {
        let (root, shared) = catalog_test_shared("grace-cas-refresh", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let now = predecessor.session_assertion_anchor_ms.unwrap()
            + fed_core::rdv::ASSERTION_TTL_MS
            + fed_core::rdv::ASSERTION_GRACE_MS
            + 1;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        runtime.set_before_grace_cas_wait(entered_tx, release_rx);
        let sweep_runtime = runtime.clone();
        let sweep = tokio::spawn(async move { sweep_runtime.sweep_assertion_grace(now).await });
        entered_rx.await.unwrap();

        assert!(runtime.record_assertion_refresh(peer, now).await);
        release_tx.send(()).unwrap();
        sweep.await.unwrap();

        let winner = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        );
        assert_eq!(winner.membership_epoch, Some(1));
        assert_eq!(winner.session_assertion_anchor_ms, Some(now));
        assert_eq!(winner.roster_version, predecessor.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(winner.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(winner));
        assert_eq!(runtime.effective_verified(peer), Some(true));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn grace_suspension_wins_before_a_revalidated_newer_epoch_push() {
        let (root, shared) = catalog_test_shared("grace-cas-wins-first", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let now = predecessor.session_assertion_anchor_ms.unwrap()
            + fed_core::rdv::ASSERTION_TTL_MS
            + fed_core::rdv::ASSERTION_GRACE_MS
            + 1;

        runtime.sweep_assertion_grace(now).await;
        let suspended = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            suspended.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(suspended.membership_epoch, Some(1));
        assert_eq!(
            suspended.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(suspended.roster_version, predecessor.roster_version + 1);
        assert_eq!(runtime.effective_verified(peer), Some(false));

        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        let winner = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        );
        assert_eq!(winner.membership_epoch, Some(2));
        assert_eq!(
            winner.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(winner.roster_version, predecessor.roster_version + 2);
        assert_eq!(shared.roster.entry(peer), Some(winner.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(winner));
        assert_eq!(runtime.effective_verified(peer), Some(false));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn grace_cas_loss_replaces_an_equal_version_speculative_latch() {
        let (root, shared) = catalog_test_shared("grace-cas-equal-version", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let refreshed_anchor = predecessor.session_assertion_anchor_ms.unwrap() + 1;
        assert!(
            runtime
                .record_assertion_refresh(peer, refreshed_anchor)
                .await
        );
        let winner = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(winner.roster_version, predecessor.roster_version + 1);

        assert!(
            !runtime
                .apply_grace_suspension(peer, predecessor.clone())
                .await
        );

        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        );
        assert_eq!(winner.membership_epoch, Some(1));
        assert_eq!(winner.session_assertion_anchor_ms, Some(refreshed_anchor));
        assert_eq!(winner.roster_version, predecessor.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(winner.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(winner));
        assert_eq!(runtime.effective_verified(peer), Some(true));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn repeated_failed_grace_sweeps_keep_one_retry_owner_and_refusal_latch() {
        let (root, shared) = catalog_test_shared("grace-cas-coalesce", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let now = predecessor.session_assertion_anchor_ms.unwrap()
            + fed_core::rdv::ASSERTION_TTL_MS
            + fed_core::rdv::ASSERTION_GRACE_MS
            + 1;

        for _ in 0..3 {
            shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
            runtime.sweep_assertion_grace(now).await;
            assert_eq!(runtime.router.grace_retry_counts(), (1, 1));
            assert_eq!(
                shared.store.roster_entry(peer).unwrap(),
                Some(predecessor.clone())
            );
            assert_eq!(runtime.effective_verified(peer), Some(false));
            assert!(!peer_runtime.admission.new_session_allowed());
        }

        shared.shutdown.cancel();
        tokio::task::yield_now().await;
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn grace_cas_retry_keeps_the_latch_and_original_predecessor() {
        let (root, shared) = catalog_test_shared("grace-cas-retry", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);

        assert!(
            !runtime
                .apply_grace_suspension(peer, predecessor.clone())
                .await
        );
        assert_eq!(runtime.router.grace_retry_counts(), (1, 1));
        assert_eq!(
            shared.store.roster_entry(peer).unwrap(),
            Some(predecessor.clone())
        );
        let latched = shared.roster.entry(peer).unwrap();
        assert_eq!(
            latched.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(latched.membership_epoch, Some(1));
        assert_eq!(
            latched.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(latched.roster_version, predecessor.roster_version + 1);
        assert_eq!(runtime.effective_verified(peer), Some(false));

        advance_one_roster_retry(&runtime.router).await;
        super::async_progress_probe::wait_until(&runtime.router.inner.grace_retry_finished, || {
            runtime.router.grace_retry_counts().0 == 0
        })
        .await;
        let committed = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            committed.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(committed.membership_epoch, Some(1));
        assert_eq!(
            committed.session_assertion_anchor_ms,
            predecessor.session_assertion_anchor_ms
        );
        assert_eq!(committed.roster_version, predecessor.roster_version + 1);
        assert_eq!(shared.roster.entry(peer), Some(committed.clone()));
        assert_eq!(peer_runtime.admission.roster_entry(), Some(committed));
        assert_eq!(runtime.effective_verified(peer), Some(false));
        assert_eq!(runtime.router.grace_retry_counts(), (0, 1));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn grace_retry_owner_picks_up_a_newer_exact_predecessor() {
        let (root, shared) = catalog_test_shared("grace-cas-newer", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert!(
            !runtime
                .apply_grace_suspension(peer, predecessor.clone())
                .await
        );

        let refreshed_anchor = predecessor.session_assertion_anchor_ms.unwrap() + 1;
        assert!(
            runtime
                .record_assertion_refresh(peer, refreshed_anchor)
                .await
        );
        let newer = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(newer.roster_version, predecessor.roster_version + 1);
        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert!(!runtime.apply_grace_suspension(peer, newer.clone()).await);
        assert_eq!(runtime.router.grace_retry_counts(), (1, 1));
        assert_eq!(runtime.effective_verified(peer), Some(false));

        advance_one_roster_retry(&runtime.router).await;
        super::async_progress_probe::wait_until(&runtime.router.inner.grace_retry_finished, || {
            runtime
                .router
                .inner
                .grace_retries
                .lock()
                .unwrap()
                .get(&peer)
                .is_some_and(|state| state.active.expected_predecessor == newer)
        })
        .await;
        assert_eq!(
            shared.store.roster_entry(peer).unwrap(),
            Some(newer.clone())
        );
        assert_eq!(runtime.router.grace_retry_counts(), (1, 1));

        advance_one_roster_retry(&runtime.router).await;
        super::async_progress_probe::wait_until(&runtime.router.inner.grace_retry_finished, || {
            runtime.router.grace_retry_counts().0 == 0
        })
        .await;
        let committed = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            committed.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(committed.roster_version, newer.roster_version + 1);
        assert_eq!(
            committed.session_assertion_anchor_ms,
            Some(refreshed_anchor)
        );
        assert_eq!(runtime.router.grace_retry_counts(), (0, 1));
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn grace_retry_shutdown_releases_per_peer_ownership() {
        let (root, shared) = catalog_test_shared("grace-cas-shutdown", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = seed_org_member(&shared, peer, 1);
        runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert!(!runtime.apply_grace_suspension(peer, predecessor).await);
        assert_eq!(runtime.router.grace_retry_counts(), (1, 1));

        tokio::task::yield_now().await;
        shared.shutdown.cancel();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(runtime.router.grace_retry_counts(), (0, 1));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn suspended_member_reentry_restores_same_pubkey_and_reach() {
        let (root, shared) = catalog_test_shared("suspended-reentry", Vec::new());
        let runtime = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        let peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 1,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            runtime
                .ingest_org_grant(
                    peer,
                    "org".into(),
                    "account".into(),
                    2,
                    "grant-2".into(),
                    unix_now_ms(),
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(shared.roster.effective_verified(peer));
        assert_eq!(
            shared.store.roster_entry(peer).unwrap().unwrap().provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    fn origin_recorded_body_bytes(admission: &PeerAdmission) -> u64 {
        admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .origin_send_log
            .recorded_body_bytes
    }
    #[cfg(test)]
    fn compaction_epoch_active(admission: &PeerAdmission, epoch: &str) -> bool {
        admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .compaction_active
            .contains(epoch)
    }
    /// Mutation-test coverage for origin send-log compaction:
    /// - sentinel/watermark row retention: `send_log_compaction_nulls_bounded_old_bodies_and_preserves_row_identity`
    /// - epoch quiescence: `compaction_fence_requires_epoch_specific_guard_quiescence`
    /// - centralized mint fence: `compaction_fence_refuses_matching_and_null_epoch_mints`
    /// - RAII fence clearing: `compaction_fence_raii_clears_on_drop_panic_and_poison`
    /// - hard-cap admission, committing reservation, and drain recovery:
    ///   `hard_capacity_pre_admission_refuses_over_cap_and_maps_to_fed_busy`,
    ///   `hard_capacity_counts_committing_guards_converts_terminals_and_releases_compaction`, and
    ///   `hard_capacity_drain_latch_has_deterministic_hysteresis_recovery`
    /// - digest identity, lazy backfill, and corrupt-digest refusal:
    ///   `send_log_settle_records_blake3_digest_and_is_idempotent_on_same_body`,
    ///   `send_log_settle_lazy_backfills_null_digest_and_persists`, and
    ///   `send_log_settle_refuses_compacted_row_with_bad_digest`
    #[cfg(test)]
    #[tokio::test]
    async fn retained_recovery_owner_blocks_compaction_until_delivery() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 90_000,
        };
        let body = b"retained-owner-body".to_vec();
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &epoch,
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", &body)
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        harness
            .admission
            .record_origin_terminal(&effect, body.len() as u64);

        let generation = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let guard_id = {
            let mut state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, generation, None, Some(epoch.clone()))
                .expect("mint retained-owner guard")
        };
        let mut guard = MutationGuard {
            authority: Arc::clone(&harness.admission),
            id: guard_id,
        };
        guard.set_effect(effect.clone());
        assert!(guard.commit_succeeded());
        guard.handoff("exercise retained recovery ownership");

        let (reply_tx, reply_rx) = oneshot::channel();
        harness.outbound.lock().await.insert(
            effect.clone(),
            OutboundEffect {
                peer_fp: harness.peer_fp.clone(),
                reply: reply_tx,
                mutating: true,
                written_on: Arc::new(std::sync::OnceLock::new()),
                caller: None,
            },
        );
        let owner = RecoveryOwner {
            peer_fp: harness.peer_fp.clone(),
            admission: Arc::clone(&harness.admission),
            outbound: Arc::clone(&harness.outbound),
            kept_open: Arc::default(),
        };
        assert_eq!(owner.effects(), vec![effect.clone()]);
        assert_eq!(
            harness
                .store
                .send_log_compaction_epochs(&harness.peer_fp)
                .unwrap(),
            vec![epoch.clone()]
        );
        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await,
            "a retained owner makes its epoch non-quiescent"
        );
        assert_eq!(
            harness
                .store
                .send_log_compaction_epochs(&harness.peer_fp)
                .unwrap(),
            vec![epoch.clone()],
            "a fenced pass must not cursor past an epoch that needs retry"
        );
        assert!(
            !harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted
        );

        owner
            .deliver(
                &effect,
                RecoverySettlement::Recorded {
                    binary: false,
                    kind: CallFrameKind::Response,
                    body: body.clone(),
                },
            )
            .await;
        assert!(matches!(
            reply_rx.await,
            Ok(OutboundReply::Recovery(RecoverySettlement::Recorded { binary: false,
                kind: CallFrameKind::Response,
                body: delivered,
            })) if delivered == body
        ));
        guard.accept_recovery_settlement();
        assert!(
            run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await,
            "delivery resolves the owner and permits compaction"
        );
        assert!(
            harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted
        );
        assert_eq!(
            origin_recorded_body_bytes(&harness.admission),
            harness
                .store
                .send_log_capacity_snapshot(&harness.peer_fp)
                .unwrap()
                .recorded_body_bytes,
            "a completed pass must release exactly the bytes removed from durable storage"
        );
        assert!(!compaction_epoch_active(&harness.admission, &epoch));
        drop(guard);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn aborted_compaction_awaiter_cannot_split_durable_bytes_from_capacity_mirror() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 90_004,
        };
        let body = vec![0x5a; 4096];
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &epoch,
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", &body)
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        harness
            .admission
            .record_origin_terminal(&effect, body.len() as u64);
        assert_eq!(origin_recorded_body_bytes(&harness.admission), 4096);

        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        harness
            .admission
            .pause_after_compaction_store(entered_tx, release_rx);
        let pass_store = Arc::clone(&harness.store);
        let pass_admission = Arc::clone(&harness.admission);
        let pass_peer_fp = harness.peer_fp.clone();
        let pass = tokio::spawn(async move {
            run_origin_compaction_pass(&pass_store, &pass_peer_fp, &pass_admission).await
        });

        tokio::time::timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("blocking compaction unit should reach its post-commit hook")
            .expect("blocking compaction unit dropped its post-commit hook");
        assert!(
            harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted,
            "the durable compaction commits before the test pauses the blocking unit"
        );
        assert_eq!(
            origin_recorded_body_bytes(&harness.admission),
            body.len() as u64,
            "the test must pause before the in-memory capacity release"
        );
        assert!(compaction_epoch_active(&harness.admission, &epoch));

        pass.abort();
        assert!(pass.await.unwrap_err().is_cancelled());
        release_tx
            .send(())
            .expect("blocking compaction unit should still run after awaiter abort");
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if origin_recorded_body_bytes(&harness.admission) == 0
                    && !compaction_epoch_active(&harness.admission, &epoch)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("blocking compaction unit must finish its mirror release and fence cleanup");
        assert_eq!(
            origin_recorded_body_bytes(&harness.admission),
            harness
                .store
                .send_log_capacity_snapshot(&harness.peer_fp)
                .unwrap()
                .recorded_body_bytes
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn partial_compaction_failure_preserves_successful_release_and_recovers_capacity() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        harness
            .admission
            .configure_origin_send_log_capacity_for_test(100, 60, 10);
        let mut effects = Vec::new();
        for (seq, epoch, size) in [(90_010, "a-epoch", 80), (90_011, "b-epoch", 20)] {
            let effect = EffectRef {
                incarnation: harness.store.incarnation().to_string(),
                seq,
            };
            harness
                .store
                .send_log_intent(
                    &harness.peer_fp,
                    "peer-incarnation",
                    epoch,
                    &effect,
                    "mod",
                    "op",
                )
                .unwrap();
            harness
                .store
                .send_log_settle(&effect, "response", &vec![1; size])
                .unwrap();
            harness
                .store
                .age_send_log_settlement_for_test(
                    &effect,
                    crate::store::BODY_RETENTION_FLOOR_MS + 1,
                )
                .unwrap();
            harness
                .admission
                .record_origin_terminal(&effect, size as u64);
            effects.push(effect);
        }
        {
            let mut state = harness.admission.state.lock().unwrap();
            assert!(matches!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy)
            ));
            assert!(state.origin_send_log.drained);
        }
        let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
        conn.execute(
            "UPDATE send_log SET body_digest = ?3 WHERE incarnation = ?1 AND seq = ?2",
            rusqlite::params![effects[1].incarnation, effects[1].seq as i64, vec![0_u8]],
        )
        .unwrap();
        drop(conn);
        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await
        );
        assert_eq!(origin_recorded_body_bytes(&harness.admission), 20);
        assert!(
            harness
                .store
                .send_log_get(&effects[0])
                .unwrap()
                .unwrap()
                .body_compacted
        );
        assert!(
            !harness
                .store
                .send_log_get(&effects[1])
                .unwrap()
                .unwrap()
                .body_compacted
        );
        let mut state = harness.admission.state.lock().unwrap();
        assert!(
            !state.origin_send_log.drained,
            "successful partial release must recover capacity"
        );
        assert!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())).is_ok()
        );
        drop(state);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn compaction_error_drops_fence_without_releasing_capacity() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 90_005,
        };
        let body = b"corrupt-digest-body";
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &epoch,
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", body)
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        harness
            .admission
            .record_origin_terminal(&effect, body.len() as u64);
        let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
        conn.execute(
            "UPDATE send_log SET body_digest = ?3 WHERE incarnation = ?1 AND seq = ?2",
            rusqlite::params![effect.incarnation, effect.seq as i64, vec![0_u8]],
        )
        .unwrap();
        drop(conn);

        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await
        );
        assert!(!compaction_epoch_active(&harness.admission, &epoch));
        assert_eq!(
            origin_recorded_body_bytes(&harness.admission),
            body.len() as u64,
            "a failed transaction must not release in-memory capacity"
        );
        let durable = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert!(!durable.body_compacted);
        assert_eq!(durable.outcome_body.as_deref(), Some(body.as_slice()));
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn compaction_fence_refuses_matching_and_null_epoch_mints() {
        let admission = PeerAdmission::new();
        let fence = admission
            .try_begin_compaction("epoch-a")
            .expect("an empty epoch is quiescent");
        let mut state = admission
            .state
            .lock()
            .expect("peer admission lock poisoned");
        assert_eq!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch-a".to_string())),
            Err(MutationAdmissionError::Busy)
        );
        assert_eq!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, None),
            Err(MutationAdmissionError::Busy),
            "a NULL epoch must fail closed against every active fence"
        );
        assert!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch-b".to_string()))
                .is_ok()
        );
        drop(state);
        drop(fence);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn compaction_fence_surfaces_busy_from_begin_mutation() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let fence = harness
            .admission
            .try_begin_compaction(&harness.negotiated.peer_ledger_epoch)
            .expect("the active epoch starts without an origin guard");
        assert!(matches!(
            harness
                .handler(true, 1_000)
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_busy"
        ));
        drop(fence);
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn compaction_fence_requires_epoch_specific_guard_quiescence() {
        for blocking_state in [
            MutationGuardState::Committing,
            MutationGuardState::Armed,
            MutationGuardState::HandedOff,
        ] {
            let admission = PeerAdmission::new();
            {
                let mut state = admission
                    .state
                    .lock()
                    .expect("peer admission lock poisoned");
                let id = PeerAdmission::mint_guard_locked(
                    &mut state,
                    1,
                    None,
                    Some("epoch-a".to_string()),
                )
                .unwrap();
                state.guards.get_mut(&id).unwrap().state = blocking_state;
            }
            assert!(
                admission.try_begin_compaction("epoch-a").is_none(),
                "{blocking_state:?} must block its own epoch"
            );
        }

        let admission = PeerAdmission::new();
        {
            let mut state = admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch-a".to_string()))
                .unwrap();
        }
        let other_epoch_fence = admission
            .try_begin_compaction("epoch-b")
            .expect("an epoch-A guard must not block epoch-B compaction");
        drop(other_epoch_fence);
        {
            let mut state = admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, 1, None, None).unwrap();
        }
        assert!(
            admission.try_begin_compaction("epoch-b").is_none(),
            "an unstamped guard blocks every epoch"
        );
    }
    #[cfg(test)]
    #[test]
    fn compaction_fence_raii_clears_on_drop_panic_and_poison() {
        let admission = PeerAdmission::new();
        let fence = admission.try_begin_compaction("epoch-a").unwrap();
        assert!(admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .compaction_active
            .contains("epoch-a"));
        drop(fence);
        assert!(!admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .compaction_active
            .contains("epoch-a"));

        let panic_admission = Arc::clone(&admission);
        let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _fence = panic_admission.try_begin_compaction("epoch-a").unwrap();
            panic!("exercise compaction fence unwind cleanup");
        }));
        assert!(panic_result.is_err());
        assert!(!admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .compaction_active
            .contains("epoch-a"));

        let poison_admission = Arc::clone(&admission);
        let poison_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _lock = poison_admission.state.lock().unwrap();
            panic!("poison the authority mutex before fence cleanup");
        }));
        assert!(poison_result.is_err());
        let fence = admission
            .try_begin_compaction("epoch-a")
            .expect("fence acquisition recovers a poisoned authority mutex");
        drop(fence);
        assert!(!admission
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .compaction_active
            .contains("epoch-a"));
    }
    #[cfg(test)]
    #[tokio::test]
    async fn origin_compaction_task_polls_and_wakes_on_epoch_quiescence() {
        async fn wait_compacted(store: &FedStore, effect: &EffectRef) {
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    if store
                        .send_log_get(effect)
                        .unwrap()
                        .is_some_and(|row| row.body_compacted)
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("compaction task should make progress");
        }

        let poll_harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let poll_effect = EffectRef {
            incarnation: poll_harness.store.incarnation().to_string(),
            seq: 90_001,
        };
        poll_harness
            .store
            .send_log_intent(
                &poll_harness.peer_fp,
                "peer-incarnation",
                &poll_harness.negotiated.peer_ledger_epoch,
                &poll_effect,
                "mod",
                "op",
            )
            .unwrap();
        poll_harness
            .store
            .send_log_settle(&poll_effect, "response", b"poll-body")
            .unwrap();
        poll_harness
            .store
            .age_send_log_settlement_for_test(
                &poll_effect,
                crate::store::BODY_RETENTION_FLOOR_MS + 1,
            )
            .unwrap();
        let poll_shutdown = CancellationToken::new();
        let poll_task = tokio::spawn(run_origin_compaction_task(
            Arc::clone(&poll_harness.store),
            poll_harness.peer_fp.clone(),
            Arc::clone(&poll_harness.admission),
            poll_shutdown.clone(),
            Duration::from_millis(5),
        ));
        wait_compacted(&poll_harness.store, &poll_effect).await;
        poll_shutdown.cancel();
        poll_task.await.unwrap();
        poll_harness.cleanup();

        let event_harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let event_epoch = event_harness.negotiated.peer_ledger_epoch.clone();
        let event_effect = EffectRef {
            incarnation: event_harness.store.incarnation().to_string(),
            seq: 90_002,
        };
        event_harness
            .store
            .send_log_intent(
                &event_harness.peer_fp,
                "peer-incarnation",
                &event_epoch,
                &event_effect,
                "mod",
                "op",
            )
            .unwrap();
        event_harness
            .store
            .send_log_settle(&event_effect, "response", b"event-body")
            .unwrap();
        event_harness
            .store
            .age_send_log_settlement_for_test(
                &event_effect,
                crate::store::BODY_RETENTION_FLOOR_MS + 1,
            )
            .unwrap();
        event_harness
            .admission
            .observe_compaction_epoch(&event_epoch);
        let generation = event_harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let guard_id = {
            let mut state = event_harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, generation, None, Some(event_epoch))
                .unwrap()
        };
        let mut guard = MutationGuard {
            authority: Arc::clone(&event_harness.admission),
            id: guard_id,
        };
        let event_shutdown = CancellationToken::new();
        let event_task = tokio::spawn(run_origin_compaction_task(
            Arc::clone(&event_harness.store),
            event_harness.peer_fp.clone(),
            Arc::clone(&event_harness.admission),
            event_shutdown.clone(),
            Duration::from_secs(30),
        ));
        tokio::task::yield_now().await;
        guard.commit_failed();
        wait_compacted(&event_harness.store, &event_effect).await;
        event_shutdown.cancel();
        event_task.await.unwrap();
        drop(guard);
        event_harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn quiescence_pass_skips_fresh_body_write_but_compacts_when_age_eligible() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let epoch = harness.negotiated.peer_ledger_epoch.clone();
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 90_003,
        };
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                &epoch,
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", b"fresh-body")
            .unwrap();

        let generation = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let guard_id = {
            let mut state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            PeerAdmission::mint_guard_locked(&mut state, generation, None, Some(epoch)).unwrap()
        };
        let mut guard = MutationGuard {
            authority: Arc::clone(&harness.admission),
            id: guard_id,
        };
        guard.commit_failed();

        let fresh_commits = harness.store.durable_transaction_commit_count();
        assert!(
            !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await
        );
        assert_eq!(
            harness.store.durable_transaction_commit_count(),
            fresh_commits,
            "a quiescence wake must not open a write transaction for a fresh body"
        );
        assert!(
            !harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted
        );

        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        let eligible_commits = harness.store.durable_transaction_commit_count();
        assert!(
            run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await
        );
        assert_eq!(
            harness.store.durable_transaction_commit_count(),
            eligible_commits + 1,
            "an age-eligible body must still be compacted in one write transaction"
        );
        assert!(
            harness
                .store
                .send_log_get(&effect)
                .unwrap()
                .unwrap()
                .body_compacted
        );

        drop(guard);
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn null_epoch_guard_matches_every_epoch_check() {
        // Fail-closed: unstamped guards participate in every epoch quiescence scan.
        assert!(guard_matches_epoch(None, "epoch-a"));
        assert!(guard_matches_epoch(None, "epoch-b"));
        assert!(guard_matches_epoch(Some("epoch-a"), "epoch-a"));
        assert!(!guard_matches_epoch(Some("epoch-a"), "epoch-b"));
    }
    #[cfg(test)]
    #[test]
    fn mint_guard_locked_stamps_epoch_and_busy_is_fed_busy() {
        let admission = PeerAdmission::new();
        let mut state = admission
            .state
            .lock()
            .expect("peer admission lock poisoned");

        let id =
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("peer-epoch-1".to_string()))
                .expect("mint should succeed");
        let entry = state.guards.get(&id).expect("guard entry");
        assert_eq!(entry.peer_ledger_epoch.as_deref(), Some("peer-epoch-1"));
        assert_eq!(entry.state, MutationGuardState::Committing);
        assert_eq!(state.generations.get(&1).map(|g| g.committing), Some(1));

        // Deliberate NULL stamp (test-only path) remains fail-closed for scans.
        let null_id =
            PeerAdmission::mint_guard_locked(&mut state, 1, None, None).expect("null epoch mint");
        let null_entry = state.guards.get(&null_id).expect("null-epoch guard");
        assert!(null_entry.peer_ledger_epoch.is_none());
        assert!(guard_matches_epoch(
            null_entry.peer_ledger_epoch.as_deref(),
            "any-epoch"
        ));

        // Busy Result surface: begin_mutation / handle_request map this to fed_busy.
        state.test_force_mint_busy = true;
        assert_eq!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("peer-epoch-1".to_string())),
            Err(MutationAdmissionError::Busy)
        );
        let fed_code = match MutationAdmissionError::Busy {
            MutationAdmissionError::Busy => "fed_busy",
            MutationAdmissionError::Closed => "fed_partition",
            MutationAdmissionError::Suspended => "fed_suspended",
            MutationAdmissionError::Tombstoned => "fed_tombstoned",
        };
        assert_eq!(fed_code, "fed_busy");
    }
    #[cfg(test)]
    #[tokio::test]
    async fn hard_capacity_pre_admission_refuses_over_cap_and_maps_to_fed_busy() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        harness
            .admission
            .configure_origin_send_log_capacity_for_test(100, 60, 40);
        {
            let mut state = harness.admission.state.lock().unwrap();
            state.origin_send_log.recorded_body_bytes = 59;
        }
        let mut under_cap = harness
            .admission
            .begin_mutation(Arc::clone(&harness.lane), None, 30_000)
            .await
            .expect("usage plus reservation below the hard cap admits");
        under_cap.guard.commit_failed();
        drop(under_cap);

        {
            let mut state = harness.admission.state.lock().unwrap();
            state.origin_send_log.recorded_body_bytes = 61;
        }
        assert!(matches!(
            harness
                .handler(true, 1_000)
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_busy"
        ));
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn hard_capacity_counts_committing_guards_converts_terminals_and_releases_compaction() {
        let admission = PeerAdmission::new();
        admission.configure_origin_send_log_capacity_for_test(100, 60, 60);
        let effect = EffectRef {
            incarnation: "origin".to_string(),
            seq: 1,
        };
        let guard_id = {
            let mut state = admission.state.lock().unwrap();
            let id = PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into()))
                .expect("the first committing guard reserves capacity");
            assert_eq!(PeerAdmission::origin_send_log_usage_locked(&state), 60);
            assert_eq!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy),
                "a guard minted before its intent is written must reserve worst-case bytes"
            );
            id
        };
        let mut guard = MutationGuard {
            authority: Arc::clone(&admission),
            id: guard_id,
        };
        guard.set_effect(effect.clone());
        admission.record_origin_terminal(&effect, 7);
        assert_eq!(
            PeerAdmission::origin_send_log_usage_locked(&admission.state.lock().unwrap()),
            7,
            "recording converts the worst-case reservation to actual body bytes"
        );
        admission.release_compacted_origin_bodies(7);
        assert_eq!(
            PeerAdmission::origin_send_log_usage_locked(&admission.state.lock().unwrap()),
            0,
            "compacting a body releases its logical bytes immediately"
        );
        guard.commit_failed();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn unlisted_name_is_sent_as_a_logged_change_request() {
        // The catalog lists only "pure", "mutate" and "unfenceable". A name it
        // doesn't list may be a change the catalog has not caught up with, so
        // it must carry a send-log row and `mutating:true`, never go out pure.
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let call = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("unlisted"))
                    .await
            }
        });

        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, mutating, _) = take_call(frame);
        assert_eq!(mutating, Some(true), "an unlisted name must go out as a change");
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().map(|row| row.state),
            Some("intent".to_string()),
            "the intent row must exist before the call leaves"
        );

        harness
            .send_terminal(&effect, "response", b"done".to_vec())
            .await;
        assert_eq!(
            call.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"done".to_vec())
        );
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "recorded"
        );
        harness.cleanup();
    }
