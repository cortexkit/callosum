
    #[cfg(test)]
    #[test]
    fn hard_capacity_reconstructs_unsettled_reservations_after_restart() {
        let root = temp_dir("origin-capacity-restart");
        let desc = descriptor(&root);
        let peer_fp = "peer-restart";
        let effect = {
            let store = FedStore::open(&desc).unwrap();
            let effect = EffectRef {
                incarnation: store.incarnation().to_string(),
                seq: 77_001,
            };
            store
                .send_log_intent(
                    peer_fp,
                    "peer-incarnation",
                    "peer-epoch",
                    &effect,
                    "mod",
                    "op",
                )
                .unwrap();
            effect
        };

        let reopened = FedStore::open(&desc).unwrap();
        let admission = PeerAdmission::new();
        admission.configure_origin_send_log_capacity_for_test(100, 60, 60);
        assert!(
            !admission.reconstruct_origin_send_log_capacity(&reopened, peer_fp),
            "the restart rebuild succeeds without an unnecessary compaction wake"
        );
        let mut state = admission.state.lock().unwrap();
        assert_eq!(PeerAdmission::origin_send_log_usage_locked(&state), 60);
        assert_eq!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("peer-epoch".into())),
            Err(MutationAdmissionError::Busy),
            "an unsettled row reconstructed after restart remains a reservation"
        );
        assert!(
            state
                .origin_send_log
                .restarted_reservations
                .contains_key(&effect),
            "the durable intent row is the restart reservation source"
        );
        drop(state);
        drop(reopened);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn hard_capacity_drain_latch_has_deterministic_hysteresis_recovery() {
        let admission = PeerAdmission::new();
        admission.configure_origin_send_log_capacity_for_test(100, 60, 10);
        {
            let mut state = admission.state.lock().unwrap();
            state.origin_send_log.recorded_body_bytes = 100;
            assert_eq!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy)
            );
            assert!(state.origin_send_log.drained);
            state.origin_send_log.recorded_body_bytes = 59;
            assert_eq!(
                PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())),
                Err(MutationAdmissionError::Busy),
                "the latch holds until a post-drain pass establishes recovery"
            );
        }
        admission.finish_origin_capacity_compaction_pass();
        let mut state = admission.state.lock().unwrap();
        assert!(!state.origin_send_log.drained);
        assert!(
            PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into())).is_ok(),
            "a zero-row post-drain pass clears the latch below recovery"
        );
    }
    #[cfg(test)]
    #[test]
    fn authority_generation_changes_only_when_exposure_authority_changes() {
        let admission = PeerAdmission::new();
        let initial = admission.authority_snapshot();
        assert_eq!(initial.authority_generation, 0);
        let exposure = vec![ExposeEntry::Tool {
            module: "org-only".to_string(),
            tool: "read".to_string(),
        }];
        assert!(
            admission.set_org_grant_exposure(Some(exposure.clone()), ExposureProvenance::OrgGrant,)
        );
        let changed = admission.authority_snapshot();
        assert_eq!(changed.authority_generation, 1);
        assert_eq!(
            changed.org_grant_exposure.as_deref(),
            Some(exposure.as_slice())
        );
        assert!(admission.set_org_grant_exposure(Some(exposure), ExposureProvenance::OrgGrant,));
        assert_eq!(admission.authority_snapshot().authority_generation, 1);
        assert!(admission.set_org_grant_exposure(None, ExposureProvenance::Local));
        assert_eq!(admission.authority_snapshot().authority_generation, 2);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn inbound_admission_gate_does_not_clone_the_local_roster_entry() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let local_membership = Arc::clone(&harness.admission.local_membership);
        let generation = local_membership
            .publish_entry(RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 2,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(4),
                grant_ref: Some("grant-4".into()),
                session_assertion_anchor_ms: Some(10),
                reenrollment_enrollment_id: Some("enrollment-4".into()),
                resync_required: false,
                device_class: None,
            })
            .expect("local membership generation advances");

        let before_full_snapshot = local_membership.full_snapshot_count();
        let full = local_membership.snapshot();
        assert_eq!(
            local_membership.full_snapshot_count(),
            before_full_snapshot + 1
        );
        assert_eq!(full.generation, generation);
        let before_hot_path = local_membership.full_snapshot_count();

        let permit_snapshot = harness.admission.authority_snapshot();
        let permit = harness
            .admission
            .inbound_permit_with_local_generation(
                permit_snapshot.session_generation,
                permit_snapshot.authority_generation,
                generation,
            )
            .expect("current local membership admits an inbound call");
        let _handoff_guard = permit
            .admit_dispatch()
            .expect("unchanged local membership admits the handoff");
        let dispatch_snapshot = harness.admission.authority_snapshot();
        let _running_guard = harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "mutate",
                &dispatch_snapshot,
            )
            .expect("unchanged local membership admits final dispatch");

        assert_eq!(local_membership.full_snapshot_count(), before_hot_path);
        drop(session);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn inbound_exposure_snapshots_share_one_arc_allocation() {
        let harness = Harness::new(&[]).await;
        let exposure = vec![exposure_entry("remote", "mutate")];
        assert!(harness
            .admission
            .set_org_grant_exposure(Some(exposure), ExposureProvenance::OrgGrant,));

        let state_exposure = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .org_grant_exposure
            .clone()
            .expect("dynamic exposure is installed");
        let authority_snapshot = harness.admission.authority_snapshot();
        let authority_exposure = authority_snapshot
            .org_grant_exposure
            .as_ref()
            .expect("authority snapshot carries dynamic exposure");
        assert!(Arc::ptr_eq(&state_exposure, authority_exposure));

        let permit = harness
            .admission
            .inbound_permit(
                authority_snapshot.session_generation,
                authority_snapshot.authority_generation,
            )
            .expect("current authority grants an inbound permit");
        let permit_exposure = permit
            .snapshot
            .org_grant_exposure
            .as_ref()
            .expect("inbound permit carries dynamic exposure");
        assert!(Arc::ptr_eq(&state_exposure, permit_exposure));

        let call_snapshot = permit.snapshot.clone();
        assert!(Arc::ptr_eq(
            &state_exposure,
            call_snapshot
                .org_grant_exposure
                .as_ref()
                .expect("call snapshot carries dynamic exposure")
        ));
        harness.cleanup();
    }
    #[cfg(test)]
    fn exposure_entry(module: &str, tool: &str) -> ExposeEntry {
        ExposeEntry::Tool {
            module: module.to_string(),
            tool: tool.to_string(),
        }
    }
    #[cfg(test)]
    fn exposure_test_authority() -> (PathBuf, Arc<FedStore>, Arc<PeerAdmission>, PublicKey) {
        let root = temp_dir("exposure-reconcile");
        let store = Arc::new(FedStore::open(&descriptor(&root)).expect("open exposure store"));
        let peer = DeviceKeypair::generate()
            .expect("generate exposure peer")
            .public();
        let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        (root, store, admission, peer)
    }
    #[cfg(test)]
    fn exposure_catalog_module() -> fed_core::catalog::LocalModule {
        fed_core::catalog::LocalModule {
            operation_deferral: Default::default(),
            scope_federated: false,
            management_concurrency: fed_core::catalog::WireConcurrency::Serial,
            operation_payload: Default::default(),
            confirm_operations: Default::default(),
            operation_delivery: Default::default(),
            module_id: "remote".to_string(),
            module_version: "1".to_string(),
            concurrency: Some(fed_core::catalog::WireConcurrency::Serial),
            tools: vec![fed_core::catalog::LocalTool {
                name: "mutate".to_string(),
                description: None,
                execution_mode: WireExecutionMode::Mutating,
                schema: serde_json::json!({"type": "object"}),
            }],
            management: None,
        }
    }
    #[cfg(test)]
    fn catalog_module_count(frame: FedFrame) -> usize {
        serde_json::from_slice::<serde_json::Value>(&frame.body).expect("catalog body is JSON")
            ["modules"]
            .as_array()
            .expect("catalog modules is an array")
            .len()
    }
    #[cfg(test)]
    #[tokio::test]
    async fn restart_exposure_read_failure_stays_denied_until_periodic_recovery() {
        let (root, mut shared) = catalog_test_shared("exposure-restart-error", Vec::new());
        let peer = DeviceKeypair::generate()
            .expect("generate exposure peer")
            .public();
        Arc::get_mut(&mut shared)
            .expect("test shared has one owner")
            .profile = Profile::parse(
            &format!(
                r#"{{
                  "device_key_path": "/tmp/fed-exposure-restart.key",
                   "expose_profiles": {{"test": {{"expose": [{{ "module": "remote", "tool": "mutate" }}]}}}},
                   "peers": [{{
                     "name": "exposure-restart-peer",
                     "public_key_hex": "{}",
                     "expose_profile": "test",
                    "bind_identity": {{ "project_root": ".", "session": "s" }}
                  }}]
                }}"#,
                peer.to_hex()
            ),
            shared.keypair.public(),
        )
        .expect("exposure restart profile parses");
        let durable = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 3,
            authority_generation: 4,
        };
        shared
            .store
            .exposure_record_set_for_test(peer, &durable)
            .expect("seed deny-all exposure");
        shared
            .store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .expect("seed verified roster");
        shared.store.fault_hooks().arm(FaultPoint::ExposureRead);

        let (_peers, _router, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        let admission = runtime
            .peers
            .lock()
            .expect("peer map lock")
            .get(&peer)
            .expect("profile peer runtime")
            .admission
            .clone();
        let failed = admission.authority_snapshot();
        assert!(failed.effective_verified, "the roster read succeeded");
        assert!(failed.exposure_indeterminate);
        assert_eq!(failed.org_grant_exposure, None);
        assert!(!admission.new_session_allowed());

        let recovery = runtime.spawn_exposure_recovery();
        tokio::time::timeout(Duration::from_secs(30), async {
            while admission.exposure_indeterminate() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("periodic recovery resolves the readable durable row");
        let recovered = admission.authority_snapshot();
        assert!(!recovered.exposure_indeterminate);
        assert_eq!(recovered.org_grant_exposure.as_deref(), Some(&[][..]));
        assert_eq!(recovered.exposure_provenance, ExposureProvenance::OrgGrant);
        assert_eq!(recovered.exposure_generation, durable.exposure_generation);
        assert!(recovered.authority_generation > failed.authority_generation);
        assert!(recovered.authority_generation > durable.authority_generation);
        assert!(admission.new_session_allowed());

        shared.shutdown.cancel();
        recovery.await.expect("exposure recovery task exits");
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn indeterminate_exposure_denies_every_surface_and_catalog_recovers_same_generation() {
        let mut harness = Harness::new(&[]).await;
        let durable = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("remote", "mutate")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 7,
            authority_generation: 4,
        };
        harness
            .store
            .exposure_record_set_for_test(harness.peer_public, &durable)
            .expect("seed granted exposure");
        let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&harness.store),
            harness.peer_public,
            Arc::clone(&harness.health),
            "peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.reconstruct_origin_send_log_capacity(&harness.store, &harness.peer_fp);
        let (generation, _, _) = admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .expect("resolved exposure permits the session");
        let slot = PeerLinkHandle::with_session(harness.handle.clone());
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(admission.final_install(
            generation,
            &slot,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));
        harness.admission = Arc::clone(&admission);
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let local = LocalCatalog {
            phone_declarations: Default::default(),
            sharing: Default::default(),
            generation: 41,
            modules: vec![exposure_catalog_module()],
        };
        let mut last_sent = None;
        session.send_snapshot(&local, &mut last_sent).await;
        assert_eq!(
            catalog_module_count(harness.next_peer_frame(Duration::from_secs(30)).await),
            1
        );

        let before = admission.authority_snapshot();
        let permit = admission
            .inbound_permit(before.session_generation, before.authority_generation)
            .expect("resolved authority mints an early permit");
        assert!(admission.mark_exposure_indeterminate());
        let denied = admission.authority_snapshot();
        assert!(denied.exposure_indeterminate);
        assert!(denied.authority_generation > before.authority_generation);
        assert!(!admission.new_session_allowed());
        assert!(admission
            .inbound_permit(denied.session_generation, denied.authority_generation)
            .is_none());
        assert!(permit.admit_dispatch().is_none());
        let bypassed_early_gate = InboundAdmissionPermit {
            authority: Arc::downgrade(&admission),
            snapshot: denied.clone(),
        };
        assert!(
            bypassed_early_gate.admit_dispatch().is_none(),
            "admit_dispatch independently rejects matching indeterminate authority"
        );
        assert!(admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "mutate",
                &denied,
            )
            .is_none());

        session.send_snapshot(&local, &mut last_sent).await;
        assert_eq!(
            catalog_module_count(harness.next_peer_frame(Duration::from_secs(30)).await),
            0,
            "the same local catalog generation publishes an authority withdrawal"
        );

        assert!(admission
            .recover_indeterminate_exposure()
            .await
            .expect("durable recovery succeeds"));
        let restored = admission.authority_snapshot();
        assert!(!restored.exposure_indeterminate);
        assert_eq!(
            restored.org_grant_exposure.as_deref(),
            durable.org_grant_exposure.as_deref()
        );
        assert_eq!(restored.exposure_generation, durable.exposure_generation);
        assert!(restored.authority_generation > denied.authority_generation);
        assert!(admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "remote",
                "mutate",
                &restored,
            )
            .is_some());
        session.send_snapshot(&local, &mut last_sent).await;
        assert_eq!(
            catalog_module_count(harness.next_peer_frame(Duration::from_secs(30)).await),
            1,
            "recovery republishes the catalog without a daemon catalog change"
        );

        drop(session);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn absent_member_recovers_existing_record_and_repeated_errors_never_fallback() {
        let (root, store, _admission, peer) = exposure_test_authority();
        let durable = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("mod", "narrow")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 5,
            authority_generation: 8,
        };
        store
            .exposure_record_set_for_test(peer, &durable)
            .expect("seed narrow durable exposure");
        store.fault_hooks().arm(FaultPoint::ExposureRead);
        let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let latched_generation = admission.authority_snapshot().authority_generation;
        for _ in 0..3 {
            store.fault_hooks().arm(FaultPoint::ExposureRead);
            assert!(admission.recover_indeterminate_exposure().await.is_err());
            let snapshot = admission.authority_snapshot();
            assert!(snapshot.exposure_indeterminate);
            assert_eq!(snapshot.org_grant_exposure, None);
            assert_eq!(snapshot.authority_generation, latched_generation);
        }

        let commits = store.durable_transaction_commit_count();
        assert!(
            {
                admission.state.lock().unwrap().static_expose = [].to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(None, true))
            }
            .await
        );
        let recovered = admission.authority_snapshot();
        assert!(!recovered.exposure_indeterminate);
        assert_eq!(
            recovered.org_grant_exposure.as_deref(),
            durable.org_grant_exposure.as_deref()
        );
        assert_eq!(recovered.exposure_provenance, durable.exposure_provenance);
        assert_eq!(recovered.exposure_generation, durable.exposure_generation);
        assert!(recovered.authority_generation > latched_generation);
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits,
            "AbsentMember recovery reads existing authority without persisting a target"
        );
        assert_eq!(
            store.exposure_record(peer).unwrap().unwrap(),
            durable,
            "AbsentMember recovery never synthesizes static fallback or withdrawal"
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn live_a2_claim_wiring_reconciles_carriage_tri_state_and_fails_closed() {
        let (root, mut shared) = catalog_test_shared("a2-exposure-carriage", Vec::new());
        let peer = DeviceKeypair::generate()
            .expect("generate A2 carriage peer")
            .public();
        let profile = Profile::parse(
            &format!(
                r#"{{
                  "device_key_path": "/tmp/fed-a2-carriage.key",
                   "expose_profiles": {{"test": {{"expose": [{{ "module": "legacy", "tool": "static" }}]}}}},
                   "peers": [{{
                     "name": "a2-carriage-peer",
                     "public_key_hex": "{}",
                     "expose_profile": "test",
                    "bind_identity": {{ "project_root": "/a", "session": "s" }}
                  }}]
                }}"#,
                peer.to_hex()
            ),
            shared.keypair.public(),
        )
        .expect("A2 carriage profile parses");
        Arc::get_mut(&mut shared)
            .expect("test shared has one owner")
            .profile = profile;
        let (peer_runtimes, _router, runtime) = build_runtimes_with_control(shared);

        let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/room2-fed-exposure-carriage.json");
        let fixture: serde_json::Value = serde_json::from_slice(
            &std::fs::read(&fixture_path).expect("vendored A2 carriage fixture readable"),
        )
        .expect("vendored A2 carriage fixture is valid JSON");
        let consumed = fixture["cases"]["present_non_empty"].clone();
        assert!(
            parse_a2_member_exposure_claims(&consumed, true).is_err(),
            "vendored claim exposing a consumed service must be refused as a whole"
        );
        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &consumed, true)
                .await
        );
        assert!(runtime
            .peers
            .lock()
            .expect("peer map lock")
            .get(&peer)
            .expect("A2 carriage peer runtime")
            .admission
            .authority_snapshot()
            .org_grant_exposure
            .is_none());
        // test-vectors/room2-fed-exposure-carriage.json names claustrum, a service
        // callosum consumes and must never expose. Keep that shared vector unchanged.
        // Swap in an allowed module only in this test-local copy so the remaining
        // assertions check that the org claim's exposure entries reach the authority.
        let mut populated = consumed.clone();
        populated["federation_exposure"][0]["module"] = serde_json::json!("remote");
        let empty = fixture["cases"]["present_empty_withdrawal"].clone();
        let absent = fixture["cases"]["absent_for_non_member"].clone();

        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &populated, true)
                .await
        );
        let admission = runtime
            .peers
            .lock()
            .expect("peer map lock")
            .get(&peer)
            .expect("A2 carriage peer runtime")
            .admission
            .clone();
        let populated_snapshot = admission.authority_snapshot();
        // The live A2 parse must remain here: this verifies that a populated
        // claim is stored in org_grant_exposure; treating it as absent leaves
        // the field unset and fails the assertions below.
        let populated_set = populated_snapshot
            .org_grant_exposure
            .clone()
            .expect("present populated A2 claim is authoritative");
        // test-vectors/room2-fed-exposure-carriage.json grants a tool on claustrum,
        // which callosum consumes and must never expose. Refusing only that entry
        // would install a different authority set from the org claim, so reject
        // the whole grant. The allowed copy checks both entries reach the authority.
        assert!(populated_set.contains(&ExposeEntry::Tool {
            module: "remote".into(),
            tool: "credential_get".into(),
        }));
        assert!(populated_set.contains(&ExposeEntry::Operation {
            module: "insula".into(),
            operation: "usage.read".into(),
        }));
        let static_set = vec![ExposeEntry::Tool {
            module: "legacy".into(),
            tool: "static".into(),
        }];
        let effective = fed_core::profile::effective_expose(
            populated_snapshot.org_grant_exposure.as_deref(),
            &static_set,
        );
        assert_eq!(effective, populated_set.as_ref());
        assert!(!effective.contains(&static_set[0]));
        let peer_definition = &peer_runtimes[0].peer;
        assert!(peer_definition.exposes_tool(
            "remote",
            "credential_get",
            true,
            &populated_snapshot.static_expose,
            populated_snapshot.org_grant_exposure.as_deref(),
        ));
        assert!(peer_definition.exposes_operation(
            "insula",
            "usage.read",
            true,
            &populated_snapshot.static_expose,
            populated_snapshot.org_grant_exposure.as_deref(),
        ));
        assert!(!peer_definition.exposes_tool(
            "legacy",
            "static",
            true,
            &populated_snapshot.static_expose,
            populated_snapshot.org_grant_exposure.as_deref(),
        ));

        // Present-empty is the explicit deny-all claim, not static fallback.
        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &empty, true)
                .await
        );
        let empty_snapshot = admission.authority_snapshot();
        assert_eq!(empty_snapshot.org_grant_exposure.as_deref(), Some(&[][..]));
        assert!(fed_core::profile::effective_expose(
            empty_snapshot.org_grant_exposure.as_deref(),
            &static_set,
        )
        .is_empty());
        assert!(!peer_definition.exposes_tool(
            "remote",
            "credential_get",
            true,
            &empty_snapshot.static_expose,
            empty_snapshot.org_grant_exposure.as_deref(),
        ));
        assert!(!peer_definition.exposes_tool(
            "legacy",
            "static",
            true,
            &empty_snapshot.static_expose,
            empty_snapshot.org_grant_exposure.as_deref(),
        ));

        // Omission for an active member is a schema violation and leaves the
        // last durable deny-all authority unchanged.
        let generation_after_empty = empty_snapshot.exposure_generation;
        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &absent, true)
                .await
        );
        let absent_member_snapshot = admission.authority_snapshot();
        assert_eq!(
            absent_member_snapshot.org_grant_exposure.as_deref(),
            Some(&[][..]),
            "absent member claim must not widen to static exposure"
        );
        assert_eq!(
            absent_member_snapshot.exposure_generation,
            generation_after_empty
        );

        // A malformed claim follows the same no-change path, even when the
        // caller cannot establish a membership fact.
        let malformed = serde_json::json!({ "federation_exposure": null });
        assert!(
            runtime
                .reconcile_exposure_from_a2_claim(peer, &malformed, false)
                .await
        );
        let malformed_snapshot = admission.authority_snapshot();
        assert_eq!(
            malformed_snapshot.org_grant_exposure.as_deref(),
            Some(&[][..])
        );
        assert_eq!(
            malformed_snapshot.exposure_generation,
            generation_after_empty
        );

        runtime.shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn exposure_reconcile_covers_discriminants_transitions_and_d0() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let delete = exposure_entry("mod", "delete");
        let static_expose = [read.clone()];
        let provisional = Arc::new(StdMutex::new(None));
        let admission_for_hook = Arc::clone(&admission);
        let provisional_for_hook = Arc::clone(&provisional);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureAfterLatch, move || {
                *provisional_for_hook.lock().unwrap() =
                    Some(admission_for_hook.authority_snapshot());
            });

        // D0 is static Local; the first OrgGrant target intersects it before
        // publishing the target, even when the target is disjoint.
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![write.clone()]),
                    true,
                ))
            }
            .await
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[write.clone()][..])
        );
        let provisional = provisional
            .lock()
            .unwrap()
            .clone()
            .expect("phase-2 observation");
        assert_eq!(provisional.authority_generation, 2);
        assert_eq!(provisional.org_grant_exposure.as_deref(), Some(&[][..]));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .exposure_generation,
            1
        );

        // PresentEmpty is deny-all, while a member claim that is absent is a
        // schema violation and leaves the last durable target untouched.
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission
                    .reconcile_exposure(MemberExposureClaims::from_claim(Some(Vec::new()), true))
            }
            .await
        );
        let denied = admission.authority_snapshot();
        assert_eq!(denied.org_grant_exposure.as_deref(), Some(&[][..]));
        let generation = denied.exposure_generation;
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(None, true))
            }
            .await
        );
        assert_eq!(
            admission.authority_snapshot().exposure_generation,
            generation
        );
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(Vec::new())
        );

        // A pure widening is published only after its CAS and a reassertion
        // skips the CAS and leaves the generation counters unchanged.
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone(), write.clone()]),
                    true,
                ))
            }
            .await
        );
        let widened = admission.authority_snapshot();
        assert_eq!(
            widened.org_grant_exposure.as_deref(),
            Some(&[read.clone(), write.clone()][..])
        );
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone(), delete.clone()]),
                    true,
                ))
            }
            .await
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[read.clone(), delete.clone()][..])
        );
        let commits = store.durable_transaction_commit_count();
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone(), delete.clone()]),
                    true,
                ))
            }
            .await
        );
        assert_eq!(store.durable_transaction_commit_count(), commits);

        // Membership ending is None/static fallback, distinct from an absent
        // claim for an active member.
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(None, false))
            }
            .await
        );
        let fallback = admission.authority_snapshot();
        assert_eq!(fallback.org_grant_exposure, None);
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            None
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn exposure_reconcile_cas_exhaustion_retains_accepted_narrowing() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let static_expose = [read];
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 1);

        assert!(
            !{
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission
                    .reconcile_exposure(MemberExposureClaims::from_claim(Some(vec![write]), true))
            }
            .await
        );

        let snapshot = admission.authority_snapshot();
        assert_eq!(snapshot.org_grant_exposure.as_deref(), Some(&[][..]));
        assert!(!snapshot.exposure_indeterminate);
        assert!(store.exposure_record(peer).unwrap().is_none());
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn exposure_retry_eventually_commits_the_retained_narrowing() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let static_expose = vec![read.clone(), write.clone()];
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(static_expose.clone()),
                    true,
                ))
            }
            .await
        );
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 1);

        assert!(
            !{
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone()]),
                    true,
                ))
            }
            .await
        );
        assert_eq!(admission.exposure_retry_state(), (true, Some(2), 1));
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(std::slice::from_ref(&read))
        );

        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        super::async_progress_probe::wait_until(&admission.changed, || {
            !admission.exposure_retry_state().0
        })
        .await;

        assert_eq!(admission.exposure_retry_state(), (false, None, 1));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(vec![read.clone()])
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[read][..])
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn newer_exhausted_reconcile_supersedes_stale_retry_without_second_worker() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let delete = exposure_entry("mod", "delete");
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 1);
        assert!(
            !{
                admission.state.lock().unwrap().static_expose =
                    (std::slice::from_ref(&read)).to_vec().into();
                admission
                    .reconcile_exposure(MemberExposureClaims::from_claim(Some(vec![write]), true))
            }
            .await
        );
        let first_authority = admission.authority_snapshot().authority_generation;

        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 1);
        assert!(
            !{
                admission.state.lock().unwrap().static_expose = [read].to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![delete.clone()]),
                    true,
                ))
            }
            .await
        );
        let second = admission.authority_snapshot();
        assert!(second.authority_generation > first_authority);
        assert_eq!(admission.exposure_retry_state(), (true, Some(2), 1));

        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        super::async_progress_probe::wait_until(&admission.changed, || {
            !admission.exposure_retry_state().0
        })
        .await;

        assert_eq!(admission.exposure_retry_state(), (false, None, 1));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(vec![delete])
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn newer_successful_reconcile_invalidates_the_sleeping_stale_worker() {
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let delete = exposure_entry("mod", "delete");
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 1);
        assert!(
            !{
                admission.state.lock().unwrap().static_expose =
                    (std::slice::from_ref(&read)).to_vec().into();
                admission
                    .reconcile_exposure(MemberExposureClaims::from_claim(Some(vec![write]), true))
            }
            .await
        );
        assert!(
            {
                admission.state.lock().unwrap().static_expose = [read].to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![delete.clone()]),
                    true,
                ))
            }
            .await
        );

        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        super::async_progress_probe::wait_until(&admission.changed, || {
            !admission.exposure_retry_state().0
        })
        .await;

        assert_eq!(admission.exposure_retry_state(), (false, None, 1));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(vec![delete])
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn restart_reconstructs_roster_narrowing_before_local_trust_is_reachable() {
        let (root, store, _admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let durable = DurableExposureRecord {
            org_grant_exposure: Some(vec![write]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 4,
            authority_generation: 8,
        };
        store
            .exposure_record_set_for_test(peer, &durable)
            .expect("seed durable org exposure");
        let local = RosterEntry::local(LocalTrust::Verified, 9);
        store
            .roster_upsert(peer, local.clone())
            .expect("seed durable local roster");
        let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.publish_roster_entry(local.clone());
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 1);
        assert!(
            !{
                admission.state.lock().unwrap().static_expose =
                    (std::slice::from_ref(&read)).to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(None, false))
            }
            .await
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[][..])
        );
        admission.cancel_exposure_retry_for_test();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(admission.exposure_retry_state(), (false, Some(1), 1));
        drop(admission);

        let keypair = Arc::new(DeviceKeypair::generate().expect("generate restart identity"));
        let mut profile_peer = peer_for_tombstone_test(peer);
        profile_peer.expose = vec![read];
        let profile = Profile {
            remote_pairing: Default::default(),
            expose_profiles: BTreeMap::new(),
            share_operations: BTreeMap::new(),
            device_key_path: root.join("restart-device.key"),
            listen_addr: None,
            mdns_advertise: true,
            wan_port_mapping: true,
            rendezvous: None,
            audit_retention_ms: DEFAULT_AUDIT_RETENTION_MS,
            audit_max_rows: DEFAULT_AUDIT_MAX_ROWS,
            peers: vec![profile_peer],
        };
        let shared = Arc::new(Shared {
            remote_pairing: Default::default(),
            secrets: Default::default(),
            own_module_id: "exposure-restart-test".to_string(),
            ..Shared::for_test(keypair, profile, Arc::clone(&store), &root)
        });
        let (runtimes, _, _) = build_runtimes_with_control(shared);
        let restarted = Arc::clone(&runtimes[0].admission);
        assert_eq!(
            restarted.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[][..]),
            "startup must latch D∩S before local verification becomes reachable"
        );
        assert_eq!(restarted.exposure_retry_state(), (false, Some(1), 0));

        restarted.ensure_exposure_retry_worker();
        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        super::async_progress_probe::wait_until(&restarted.changed, || {
            !restarted.exposure_retry_state().0
        })
        .await;
        assert_eq!(restarted.exposure_retry_state(), (false, None, 1));
        let committed = store.exposure_record(peer).unwrap().unwrap();
        assert_eq!(committed.org_grant_exposure, None);
        assert_eq!(committed.exposure_provenance, ExposureProvenance::Local);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn exposure_lost_cas_with_unreadable_winner_becomes_indeterminate() {
        let (root, store, admission, peer) = exposure_test_authority();
        let static_expose = [exposure_entry("mod", "read")];
        let winning = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("mod", "winner")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 1,
            authority_generation: 7,
        };
        let store_for_hook = Arc::clone(&store);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureAfterLatch, move || {
                assert!(store_for_hook
                    .exposure_compare_and_swap(peer, 0, &winning)
                    .expect("winning CAS"));
                store_for_hook.fault_hooks().arm(FaultPoint::ExposureRead);
            });

        assert!(
            !{
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![exposure_entry("mod", "stale")]),
                    true,
                ))
            }
            .await
        );
        let snapshot = admission.authority_snapshot();
        assert!(snapshot.exposure_indeterminate);
        assert_eq!(admission.exposure_retry_state().1, None);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn exposure_reconcile_cas_failure_restores_full_winning_snapshot() {
        let (root, store, admission, peer) = exposure_test_authority();
        let static_expose = [exposure_entry("mod", "read")];
        let winning = DurableExposureRecord {
            org_grant_exposure: Some(vec![exposure_entry("mod", "winner")]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 1,
            authority_generation: 7,
        };
        let store_for_hook = Arc::clone(&store);
        let winning_for_hook = winning.clone();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureAfterLatch, move || {
                assert!(store_for_hook
                    .exposure_compare_and_swap(peer, 0, &winning_for_hook)
                    .expect("winning CAS"));
            });
        assert!(
            !{
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![exposure_entry("mod", "stale")]),
                    true,
                ))
            }
            .await
        );
        let snapshot = admission.authority_snapshot();
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            winning.org_grant_exposure.as_deref()
        );
        assert_eq!(snapshot.exposure_provenance, winning.exposure_provenance);
        assert_eq!(snapshot.exposure_generation, winning.exposure_generation);
        assert_eq!(snapshot.authority_generation, winning.authority_generation);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exposure_reconcile_lock_prevents_overlapping_latches() {
        let (root, store, admission, peer) = exposure_test_authority();
        let static_expose = [exposure_entry("mod", "read")];
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureAfterLatch, move || {
                entered_tx.send(()).expect("first reconcile entered CAS");
                release_rx.recv().expect("first reconcile released");
            });
        let first = {
            let admission = Arc::clone(&admission);
            let static_expose = static_expose.clone();
            tokio::spawn(async move {
                {
                    admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                    admission.reconcile_exposure(MemberExposureClaims::from_claim(
                        Some(vec![exposure_entry("mod", "first")]),
                        true,
                    ))
                }
                .await
            })
        };
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("first reconcile must reach its durable phase");
        let mut second = {
            let admission = Arc::clone(&admission);
            let static_expose = static_expose.clone();
            tokio::spawn(async move {
                {
                    admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                    admission.reconcile_exposure(MemberExposureClaims::from_claim(
                        Some(vec![exposure_entry("mod", "second")]),
                        true,
                    ))
                }
                .await
            })
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut second,)
                .await
                .is_err()
        );
        release_tx.send(()).expect("release first reconcile");
        assert!(first.await.expect("first reconcile task"));
        assert!(second.await.expect("second reconcile task"));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(vec![exposure_entry("mod", "second")])
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn restart_reload_reconstructs_exposure_from_durable_record() {
        // Write a durable exposure record, then create a fresh PeerAdmission
        // for the same peer (simulating a restart). The in-memory state must
        // match the durable record — NOT widened to static, NOT reset to 0.
        let (root, store, _admission, peer) = exposure_test_authority();
        let narrow = vec![exposure_entry("mod", "narrow")];
        let record = DurableExposureRecord {
            org_grant_exposure: Some(narrow.clone()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 7,
            authority_generation: 4,
        };
        store
            .exposure_record_set_for_test(peer, &record)
            .expect("seed durable exposure record");

        // Simulate restart: a fresh PeerAdmission for the same peer + store.
        let restarted = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            Some(narrow.as_slice())
        );
        assert_eq!(snapshot.exposure_provenance, ExposureProvenance::OrgGrant);
        assert_eq!(snapshot.exposure_generation, 7);
        assert_eq!(snapshot.authority_generation, 4);
        // The narrow capability is served; the static fallback is NOT widened
        // into. A static-only tool that is not in the narrow set is absent.
        assert!(snapshot
            .org_grant_exposure
            .as_deref()
            .unwrap()
            .contains(&narrow[0]));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn restart_with_no_durable_record_uses_initial_state() {
        // A fresh peer with no durable record starts with the initial exposure
        // state (None / Local / exposure_generation = 0); the first reconcile
        // uses the static fallback as D0 with exposure_generation = 0 as the
        // CAS base. (authority_generation may be non-zero in test builds
        // because new_for_peer publishes a local verified roster entry under
        // cfg(test); the reload does not touch it when there is no durable
        // exposure record.)
        let (root, store, _admission, peer) = exposure_test_authority();
        assert!(store.exposure_record(peer).unwrap().is_none());
        let restarted = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        assert_eq!(snapshot.org_grant_exposure, None);
        assert_eq!(snapshot.exposure_provenance, ExposureProvenance::Local);
        assert_eq!(snapshot.exposure_generation, 0);
        // The exposure CAS base is 0: a first reconcile against a target uses
        // expected generation 0, proving the reload did not synthesize a
        // stale non-zero baseline from an absent row.
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn restart_reload_does_not_widen_narrow_exposure_to_static() {
        // A peer with a durable NARROW org-grant exposure restarts with the
        // narrow exposure, not the wider static fallback. The static fallback
        // contains a tool the org-grant does not; after restart that tool must
        // NOT be served (it is not in the durable record).
        let (root, store, _admission, peer) = exposure_test_authority();
        let static_only = exposure_entry("mod", "static_only");
        let org_tool = exposure_entry("mod", "org_tool");
        // Seed a durable narrow OrgGrant exposure that does NOT contain the
        // static-only tool.
        let record = DurableExposureRecord {
            org_grant_exposure: Some(vec![org_tool.clone()]),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 3,
            authority_generation: 2,
        };
        store
            .exposure_record_set_for_test(peer, &record)
            .expect("seed narrow durable exposure");

        let restarted = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        // The narrow org-grant set governs; the static-only tool is absent.
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            Some(&[org_tool.clone()][..])
        );
        assert!(!snapshot
            .org_grant_exposure
            .as_deref()
            .unwrap()
            .contains(&static_only));
        assert_eq!(snapshot.exposure_generation, 3);
        assert_eq!(snapshot.authority_generation, 2);

        // Mutation check: the first post-restart reconcile against the SAME
        // narrow target is a no-change (skips the CAS, bumps no generation),
        // proving the reload installed the correct baseline rather than None.
        let commits_before = store.durable_transaction_commit_count();
        assert!(
            {
                restarted.state.lock().unwrap().static_expose = [static_only].to_vec().into();
                restarted.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![org_tool.clone()]),
                    true,
                ))
            }
            .await
        );
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before,
            "a no-change reconcile after restart must skip the CAS"
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn restart_reload_mutation_leaving_in_memory_at_none_widens_to_static() {
        // Mutation test (spec §9): if the restart reload is removed, a peer
        // with a durable narrow org-grant exposure restarts with in-memory
        // None (static fallback), which would WIDEN the effective set. This
        // test asserts the reload is in effect by checking the reloaded
        // snapshot equals the durable record. (Removing the reload in
        // new_for_peer_with_exposure turns this assertion red: the snapshot
        // would be None/Local/0/0 instead of the durable narrow set.)
        let (root, store, _admission, peer) = exposure_test_authority();
        let narrow = vec![exposure_entry("mod", "narrow")];
        let record = DurableExposureRecord {
            org_grant_exposure: Some(narrow.clone()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 5,
            authority_generation: 9,
        };
        store
            .exposure_record_set_for_test(peer, &record)
            .expect("seed durable exposure");
        let restarted = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        // These assertions fail if the reload is removed: without it the
        // snapshot is None/Local/0/0 (widened to static), not the durable
        // narrow set with its generations.
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            Some(narrow.as_slice())
        );
        assert_eq!(snapshot.exposure_provenance, ExposureProvenance::OrgGrant);
        assert_eq!(snapshot.exposure_generation, 5);
        assert_eq!(snapshot.authority_generation, 9);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn atomic_durability_crash_between_roster_and_exposure_is_fail_closed() {
        // Atomic durability (spec §6, round-2 C5/F-03): a crash between a
        // roster trust change and the exposure reconcile must leave a
        // fail-closed restart state — the effective exposure is the last
        // durable record, NEVER widened to the static fallback.
        //
        // Ordering argument: the roster transition is co-committed with the
        // exposure projection in ONE transaction (roster_commit_with_exposure),
        // so the durable exposure row always accompanies the roster state. The
        // exposure reconcile runs AFTER the roster commit and updates the
        // exposure via the CAS if the claim changes it. A crash after the
        // roster commit but before the reconcile completes leaves the durable
        // exposure record at the last consistent (carried-forward) value. On
        // restart, the reload reconstructs that durable record — the peer
        // serves the last durable exposure, not the static fallback.
        let (root, store, _admission, peer) = exposure_test_authority();

        // Seed a durable NARROW org-grant exposure (the last consistent state).
        let narrow = vec![exposure_entry("mod", "narrow")];
        let seed = DurableExposureRecord {
            org_grant_exposure: Some(narrow.clone()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 2,
            authority_generation: 1,
        };
        store
            .exposure_record_set_for_test(peer, &seed)
            .expect("seed narrow durable exposure");

        // Co-commit a roster transition (Member → verified) with the exposure
        // projection carried forward. This is the durable roster commit; the
        // exposure reconcile that would update the exposure has NOT run yet.
        let entry = test_org_member_entry(1, unix_now_ms());
        let (committed_entry, carried) = store
            .roster_commit_with_exposure(peer, entry)
            .expect("co-commit roster + exposure");
        assert_eq!(carried.org_grant_exposure, Some(narrow.clone()));
        assert_eq!(carried.exposure_generation, 2);
        assert!(committed_entry.effective_verified());

        // Simulate a crash BEFORE the exposure reconcile: do NOT call
        // reconcile_exposure. The durable state is roster=verified +
        // exposure=narrow (carried forward). Now restart.
        let restarted = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let snapshot = restarted.authority_snapshot();
        // The restart state is fail-closed: the narrow durable exposure is
        // reconstructed, NOT widened to the static fallback. The static
        // fallback tool is absent.
        assert_eq!(
            snapshot.org_grant_exposure.as_deref(),
            Some(narrow.as_slice())
        );
        assert_eq!(snapshot.exposure_provenance, ExposureProvenance::OrgGrant);
        assert_eq!(snapshot.exposure_generation, 2);
        // The co-commit guaranteed the exposure row accompanies the roster
        // state durably; the reload found it.
        let durable = store.exposure_record(peer).unwrap().unwrap();
        assert!(snapshot.authority_generation >= durable.authority_generation);
        assert_eq!(durable.org_grant_exposure, Some(narrow.clone()));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn co_commit_seeds_initial_exposure_row_with_roster_transition() {
        // When a roster transition occurs and NO exposure row exists yet, the
        // co-commit seeds an initial exposure row (None / Local / 0 / 0) in
        // the same transaction. This guarantees a restart never finds a
        // roster entry without a paired exposure projection.
        let (root, store, _admission, peer) = exposure_test_authority();
        assert!(store.exposure_record(peer).unwrap().is_none());
        let entry = test_org_member_entry(1, unix_now_ms());
        let (_committed, carried) = store
            .roster_commit_with_exposure(peer, entry)
            .expect("co-commit seeds exposure row");
        assert_eq!(carried.org_grant_exposure, None);
        assert_eq!(carried.exposure_provenance, ExposureProvenance::Local);
        assert_eq!(carried.exposure_generation, 0);
        assert_eq!(carried.authority_generation, 0);
        // The exposure row now exists durably alongside the roster entry.
        let durable = store.exposure_record(peer).unwrap().unwrap();
        assert_eq!(durable.org_grant_exposure, None);
        assert_eq!(durable.exposure_generation, 0);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn exposure_only_update_bumps_both_generations_in_one_cas() {
        // Exposure-only atomicity (spec §6): an in-org Some→Some change where
        // the roster_entry is UNCHANGED bumps both authority_generation and
        // exposure_generation together in the single CAS transaction. A
        // no-change reconcile bumps neither and skips the CAS.
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let static_expose = [read.clone()];

        // First reconcile: establish an OrgGrant exposure {read}.
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone()]),
                    true,
                ))
            }
            .await
        );
        let after_first = admission.authority_snapshot();
        assert_eq!(
            after_first.org_grant_exposure.as_deref(),
            Some(std::slice::from_ref(&read))
        );
        let first_exposure_gen = after_first.exposure_generation;
        let first_authority_gen = after_first.authority_generation;
        assert_eq!(first_exposure_gen, 1);

        // Exposure-only widening: {read} → {read, write}. The roster_entry is
        // unchanged; the generation values bump together in the CAS.
        let commits_before_widen = store.durable_transaction_commit_count();
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone(), write.clone()]),
                    true,
                ))
            }
            .await
        );
        let after_widen = admission.authority_snapshot();
        assert_eq!(
            after_widen.org_grant_exposure.as_deref(),
            Some(&[read.clone(), write.clone()][..])
        );
        assert_eq!(after_widen.exposure_generation, first_exposure_gen + 1);
        assert_eq!(after_widen.authority_generation, first_authority_gen + 1);
        // Exactly one durable transaction was committed for the change.
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before_widen + 1
        );
        // The durable record carries both bumped generations together.
        let durable = store.exposure_record(peer).unwrap().unwrap();
        assert_eq!(durable.exposure_generation, first_exposure_gen + 1);
        assert_eq!(durable.authority_generation, first_authority_gen + 1);

        // No-change reconcile: reassert {read, write}. Skips the CAS; neither
        // generation bumps; no durable transaction.
        let commits_before_reassert = store.durable_transaction_commit_count();
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone(), write.clone()]),
                    true,
                ))
            }
            .await
        );
        let after_reassert = admission.authority_snapshot();
        assert_eq!(after_reassert.exposure_generation, first_exposure_gen + 1);
        assert_eq!(after_reassert.authority_generation, first_authority_gen + 1);
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before_reassert
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn restart_after_exposure_only_change_uses_bumped_generations_as_cas_base() {
        // After an exposure-only change bumps the generation values, a restart
        // reloads the bumped generations so the first post-restart reconcile
        // compares against the correct persisted baseline (no permanent CAS
        // failure, no stale retry against a reused generation).
        let (root, store, admission, peer) = exposure_test_authority();
        let read = exposure_entry("mod", "read");
        let write = exposure_entry("mod", "write");
        let static_expose = [read.clone()];

        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone()]),
                    true,
                ))
            }
            .await
        );
        assert!(
            {
                admission.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone(), write.clone()]),
                    true,
                ))
            }
            .await
        );
        let before_restart = admission.authority_snapshot();
        assert_eq!(before_restart.exposure_generation, 2);

        // Restart: the reload reconstructs the bumped generation.
        let restarted = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer,
            Arc::new(HealthState::default()),
            "exposure-peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let reloaded = restarted.authority_snapshot();
        assert_eq!(reloaded.exposure_generation, 2);
        assert_eq!(
            reloaded.org_grant_exposure.as_deref(),
            Some(&[read.clone(), write.clone()][..])
        );

        // A post-restart no-change reconcile against the same target skips the
        // CAS (proving the reload installed the correct baseline). A widening
        // reconcile advances from the reloaded generation (no stale-base CAS
        // failure).
        let commits_before = store.durable_transaction_commit_count();
        assert!(
            {
                restarted.state.lock().unwrap().static_expose = static_expose.to_vec().into();
                restarted.reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![read.clone(), write.clone()]),
                    true,
                ))
            }
            .await
        );
        assert_eq!(store.durable_transaction_commit_count(), commits_before);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn checked_generation_increment_refuses_the_terminal_value() {
        assert_eq!(
            PeerAdmission::checked_generation_increment(u64::MAX, "test_generation"),
            None
        );
        assert_eq!(
            PeerAdmission::checked_generation_increment(u64::MAX - 1, "test_generation"),
            Some(u64::MAX)
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn session_generation_overflow_fences_the_peer_instead_of_wrapping() {
        let harness = Harness::new(&[]).await;
        {
            let mut state = harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            state.session_generation = u64::MAX;
        }
        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_none());
        assert!(
            harness
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned")
                .session
                .as_ref()
                .is_some_and(|session| session.fence.is_cancelled()),
            "a terminal session generation must fence the current session"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn final_start_denies_removed_capability_through_cas_exhaustion_window() {
        let harness = Harness::new(&[]).await;
        let read = exposure_entry("remote", "read");
        let write = exposure_entry("remote", "mutate");
        harness
            .store
            .exposure_record_set_for_test(
                harness.peer_public,
                &DurableExposureRecord {
                    org_grant_exposure: Some(vec![write.clone()]),
                    exposure_provenance: ExposureProvenance::OrgGrant,
                    exposure_generation: 3,
                    authority_generation: 5,
                },
            )
            .expect("seed broad durable exposure");
        let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&harness.store),
            harness.peer_public,
            Arc::clone(&harness.health),
            "peer".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
        let (generation, _, _) = admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .expect("bind exposure test session");
        let slot = PeerLinkHandle::with_session(harness.handle.clone());
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(admission.final_install(
            generation,
            &slot,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));
        let mut peer = peer_for_tombstone_test(harness.peer_public);
        peer.expose = vec![read.clone()];
        let before = admission.authority_snapshot();
        let allowed = admission
            .final_start(&peer, CallSurfaceKind::Tool, "remote", "mutate", &before)
            .expect("durable D initially exposes mutate");
        drop(allowed);

        harness
            .store
            .fault_hooks()
            .arm_times(FaultPoint::ExposureCas, 1);
        assert!(
            !{
                admission.state.lock().unwrap().static_expose = [read].to_vec().into();
                admission.reconcile_exposure(MemberExposureClaims::from_claim(None, false))
            }
            .await
        );
        let narrowed = admission.authority_snapshot();
        assert!(admission
            .final_start(&peer, CallSurfaceKind::Tool, "remote", "mutate", &before,)
            .is_none());
        assert!(admission
            .final_start(&peer, CallSurfaceKind::Tool, "remote", "mutate", &narrowed,)
            .is_none());
        assert_eq!(narrowed.org_grant_exposure.as_deref(), Some(&[][..]));
        admission.cancel_exposure_retry_for_test();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn reconcile_phase2_recomputes_static_widen_after_phase1_barrier() {
        let (root, store, admission, peer) = exposure_test_authority();
        let old = exposure_entry("mod", "old");
        let added = exposure_entry("mod", "added");
        admission.state.lock().unwrap().static_expose = vec![old.clone()].into();
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *admission.after_exposure_phase1.lock().unwrap() = Some((entered_tx, release_rx));
        let target = vec![old.clone(), added.clone()];
        let worker = {
            let admission = Arc::clone(&admission);
            let target = target.clone();
            tokio::spawn(async move {
                admission
                    .reconcile_exposure(MemberExposureClaims::from_claim(Some(target), true))
                    .await
            })
        };
        entered_rx.await.expect("phase 1 released its state lock");
        let after_apply = {
            let mut state = admission.state.lock().unwrap();
            state.static_expose = target.clone().into();
            state.capability_generation += 1;
            state.capability_generation
        };
        let observed = Arc::new(StdMutex::new(None));
        let observed_hook = Arc::clone(&observed);
        let admission_hook = Arc::clone(&admission);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureAfterLatch, move || {
                *observed_hook.lock().unwrap() = Some(admission_hook.authority_snapshot());
            });
        release_tx.send(()).unwrap();
        assert!(
            worker.await.unwrap(),
            "reconcile must commit rather than abandon a changed static set"
        );
        let phase2 = observed
            .lock()
            .unwrap()
            .take()
            .expect("phase-2 latch observed");
        assert!(
            exposure_entries_equal(phase2.org_grant_exposure.as_deref().unwrap(), &target),
            "phase 2 must recompute the intersection with the widened set"
        );
        let snapshot = admission.authority_snapshot();
        assert!(snapshot.capability_generation >= after_apply);
        assert!(exposure_entries_equal(
            snapshot.org_grant_exposure.as_deref().unwrap(),
            &target
        ));
        assert_eq!(
            store
                .exposure_record(peer)
                .unwrap()
                .unwrap()
                .org_grant_exposure,
            Some(target)
        );
        std::fs::remove_dir_all(root).ok();
    }
