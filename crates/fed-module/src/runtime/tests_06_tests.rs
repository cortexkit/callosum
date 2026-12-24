
    #[cfg(test)]
    fn insert_unsettled_effect(harness: &Harness, seq: u64) -> EffectRef {
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq,
        };
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                "peer-ledger-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        effect
    }
    #[cfg(test)]
    fn spawn_test_reconciliation(
        store: Arc<FedStore>,
        peer_fp: String,
        peer_ledger_epoch: String,
        handle: SessionHandle,
        pending: PendingStatusQueries,
        owner: Option<RecoveryOwner>,
    ) -> tokio::task::JoinHandle<ReconcileResult> {
        let admission = owner
            .as_ref()
            .map(|owner| Arc::clone(&owner.admission))
            .unwrap_or_else(PeerAdmission::new);
        tokio::spawn(async move {
            let permit = RecoveryPermit::acquire(Arc::new(Mutex::new(()))).await;
            reconcile_peer(
                store,
                peer_fp,
                peer_ledger_epoch,
                handle,
                pending,
                RecoveryContext { owner, admission },
                &permit,
            )
            .await
        })
    }
    #[cfg(test)]
    fn spawn_status_result_pump(
        mut events: mpsc::Receiver<SessionEvent>,
        pending: PendingStatusQueries,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                if let SessionEvent::Frame(frame) = event {
                    if let FedHeader::EffectStatusResult {
                        effect,
                        status,
                        k,
                        body_omitted,
                        ledger_complete,
                        running,
                        ledger_epoch,
                    } = frame.header
                    {
                        if let Some(answer) = StatusQueryAnswer::from_wire(
                            status,
                            k,
                            body_omitted,
                            ledger_complete,
                            running,
                            ledger_epoch,
                            frame.body,
                        ) {
                            if let Some(reply) = pending.lock().await.remove(&effect) {
                                let _ = reply.send(answer);
                            }
                        }
                    }
                }
            }
        })
    }
    #[cfg(test)]
    async fn send_not_found_status(
        harness: &mut Harness,
        effect: &EffectRef,
        ledger_complete: bool,
    ) {
        send_not_found_status_at_epoch(harness, effect, "peer-ledger-epoch", ledger_complete).await;
    }
    #[cfg(test)]
    async fn send_not_found_status_at_epoch(
        harness: &mut Harness,
        effect: &EffectRef,
        ledger_epoch: &str,
        ledger_complete: bool,
    ) {
        let header = effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            ledger_epoch,
            EffectStatusKind::NotFound,
            None,
            false,
            ledger_complete,
        );
        let frame = encode_frame(&header, &[]).unwrap();
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frame)
            .await
            .unwrap();
    }
    #[cfg(test)]
    #[test]
    fn dormant_health_is_ok() {
        let health = HealthState::default();
        health.set_dormant("peer-a", Instant::now() + Duration::from_secs(30));
        assert_eq!(health.status(), (false, false));
        let snapshot = health.snapshot();
        assert_eq!(snapshot["peers"]["peer-a"]["tunnel"], "dormant");
        assert!(snapshot["peers"]["peer-a"]["deadline_unix_ms"].is_u64());
        assert!(snapshot["peers"]["peer-a"].get("carrier").is_none());
    }
    #[cfg(test)]
    #[test]
    fn cannot_enumerate_candidate_publication_is_degraded_not_ok() {
        let health = HealthState::default();
        health.set_rendezvous(RendezvousHealth::Connected);
        health.set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);

        // Candidate publication is a separate health axis from peer tunnels and
        // rendezvous, so this condition is degraded rather than fully failing.
        // Even without dialable candidates, the failing flag stays clear while
        // the degraded flag is set.
        assert_eq!(health.status(), (false, true));
    }
    #[cfg(test)]
    #[test]
    fn unreachable_and_never_worked_loss_are_informational_but_reachable_loss_is_degraded() {
        let health = HealthState::default();
        health.set_wan_port_mapping(
            crate::wan_mapping::MappingState::Gated {
                reason: "echo unavailable".to_string(),
            },
            None,
        );
        assert_eq!(health.status(), (false, false));

        health.set_wan_port_mapping(
            crate::wan_mapping::MappingState::UnreachableFromProbeVantage {
                cached_until: 1_789_086_400_000,
            },
            None,
        );
        assert_eq!(health.status(), (false, false));

        health.set_wan_port_mapping(
            crate::wan_mapping::MappingState::Lost {
                reason: "a mapping that never worked was lost".to_string(),
                degraded: false,
            },
            None,
        );
        assert_eq!(health.status(), (false, false));

        health.set_wan_port_mapping(
            crate::wan_mapping::MappingState::Lost {
                reason: "a verified mapping was lost".to_string(),
                degraded: true,
            },
            None,
        );
        assert_eq!(health.status(), (false, true));
    }
    #[cfg(test)]
    #[test]
    fn candidate_publication_recovery_restores_prior_status() {
        let health = HealthState::default();
        health.set_rendezvous(RendezvousHealth::Connected);
        health.set_established("peer-a", CarrierKind::Tcp);
        let prior_status = health.status();

        health.set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);
        assert_ne!(health.status(), prior_status);
        health.set_candidate_publication(CandidatePublicationHealth::Healthy);
        assert_eq!(health.status(), prior_status);
    }
    #[cfg(test)]
    #[test]
    fn healthy_candidate_publication_and_rendezvous_are_ok() {
        let health = HealthState::default();
        health.set_rendezvous(RendezvousHealth::Connected);
        health.set_candidate_publication(CandidatePublicationHealth::Healthy);

        // Candidate publication is healthy in this control-plane case, so it
        // must not by itself mark health as degraded.
        assert_eq!(health.status(), (false, false));
    }
    #[cfg(test)]
    #[test]
    fn health_snapshot_distinguishes_rendezvous_and_candidate_publication() {
        let health = HealthState::default();
        health.set_rendezvous(RendezvousHealth::Connected);
        health.set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);

        let snapshot = health.snapshot();
        assert_eq!(snapshot["rendezvous"], "connected");
        assert_eq!(snapshot["candidate_publication"], "cannot_enumerate");
    }
    #[cfg(test)]
    #[test]
    fn idle_listener_awaiting_dial_is_ok_not_failing() {
        // An accept-only peer (e.g. a phone that dials in) parks in
        // `awaiting_dial` forever by design while it waits for the remote to
        // dial. That idle steady state is NEUTRAL, not a failure: no dial
        // attempt has failed. The module must report Ok, not Failing: an
        // intentional wait must not be misclassified as a failed tunnel.
        //
        // MUTATION CHECK: classifying `awaiting_dial` as DOWN (instead of
        // NEUTRAL) makes down_count == 1 here, which flips all_down to true and
        // reports Failing — turning this assertion RED.
        let health = HealthState::default();
        health.set("peer-a", "awaiting_dial");
        assert_eq!(health.status(), (false, false));
        // The per-peer tunnel detail stays visible to operators via the snapshot.
        assert_eq!(
            health.snapshot()["peers"]["peer-a"]["tunnel"],
            "awaiting_dial"
        );
    }
    #[cfg(test)]
    #[test]
    fn unpaired_discovered_peer_is_neutral_when_alone() {
        let health = HealthState::default();
        health.set("rdv-phone", "unpaired");

        assert_eq!(
            health.status(),
            (false, false),
            "an unpaired discovered peer alone is neutral"
        );
        assert_eq!(
            health.snapshot()["peers"]["rdv-phone"]["tunnel"],
            "unpaired"
        );
    }
    #[cfg(test)]
    #[test]
    fn established_and_unpaired_discovered_peers_are_ok() {
        let health = HealthState::default();
        health.set_established("paired-computer", CarrierKind::Tcp);
        health.set("rdv-phone", "unpaired");

        assert_eq!(
            health.status(),
            (false, false),
            "an unpaired peer must not degrade an established tunnel"
        );
    }
    #[cfg(test)]
    #[test]
    fn roster_suspended_paired_peer_still_degrades_health() {
        let suspended = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Suspended),
            ..RosterEntry::local(LocalTrust::Pending, 1)
        };
        let revoked = RosterEntry::local(LocalTrust::Revoked, 1);
        assert!(!is_unpaired_discovered_peer(
            PeerOrigin::RendezvousDiscovered,
            Some(&suspended),
            Some(&suspended),
        ));
        assert!(!is_unpaired_discovered_peer(
            PeerOrigin::RendezvousDiscovered,
            Some(&revoked),
            Some(&revoked),
        ));

        let health = HealthState::default();
        health.set_established("healthy-peer", CarrierKind::Tcp);
        health.set("paired-peer", FED_SUSPENDED_BYE);
        assert_eq!(
            health.status(),
            (false, true),
            "a roster-suspended paired peer remains down"
        );
    }
    #[cfg(test)]
    #[test]
    fn only_discovered_pending_or_missing_roster_is_unpaired() {
        let pending = RosterEntry::local(LocalTrust::Pending, 1);
        let verified = RosterEntry::local(LocalTrust::Verified, 1);

        assert!(is_unpaired_discovered_peer(
            PeerOrigin::RendezvousDiscovered,
            None,
            None,
        ));
        assert!(is_unpaired_discovered_peer(
            PeerOrigin::RendezvousDiscovered,
            Some(&pending),
            Some(&pending),
        ));
        assert!(!is_unpaired_discovered_peer(
            PeerOrigin::StaticProfile,
            None,
            None,
        ));
        assert!(!is_unpaired_discovered_peer(
            PeerOrigin::RendezvousDiscovered,
            Some(&pending),
            Some(&verified),
        ));
    }
    #[cfg(test)]
    #[tokio::test]
    async fn discovered_unpaired_membership_is_neutral_but_suspension_is_refused() {
        let (root, shared) = catalog_test_shared("unpaired-membership-health", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        let unpaired = runtime.add_peer_runtime(
            peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public()),
            PeerOrigin::RendezvousDiscovered,
        );
        assert_eq!(
            PeerAdmission::membership_status_with_store(
                &shared.store,
                &unpaired.peer,
                &unpaired.admission,
                unpaired.origin,
            ),
            PeerMembershipStatus::Unpaired,
        );

        let suspended_peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let suspended_entry = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Suspended),
            ..RosterEntry::local(LocalTrust::Pending, 1)
        };
        shared
            .store
            .roster_upsert(suspended_peer.public_key, suspended_entry)
            .unwrap();
        let suspended = runtime.add_peer_runtime(suspended_peer, PeerOrigin::RendezvousDiscovered);
        assert_eq!(
            PeerAdmission::membership_status_with_store(
                &shared.store,
                &suspended.peer,
                &suspended.admission,
                suspended.origin,
            ),
            PeerMembershipStatus::Refused,
        );

        std::fs::remove_dir_all(root).ok();
    }
    /// A configured peer must appear in the health map from the moment its
    /// runtime is DECLARED, not from its first report.
    ///
    /// Drives the real `add_peer_runtime` rather than poking `HealthState`
    /// directly: the seeding lives there, so a test that calls `health.set`
    /// itself would pass with the production call deleted -- it would assert
    /// that the map stores what you put in it, which was never in doubt.
    ///
    /// Before this, the only production insertion was inside the dial loop, so a
    /// peer whose runtime had not reached it was absent from the map and
    /// `status()` aggregated over whoever had reported: a vacuous universal,
    /// "all peers are fine" computed over the peers that showed up.
    #[cfg(test)]
    #[tokio::test]
    async fn health_enumerates_declared_peers_not_reporting_ones() {
        let (root, shared) = catalog_test_shared("health-declared", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = Arc::new(RendezvousRuntime::new(Arc::clone(&shared), router));
        let peer_public = DeviceKeypair::generate().unwrap().public();

        // No dial, no report -- only declaration.
        let _peer_runtime = runtime.add_peer_runtime(
            peer_for_tombstone_test(peer_public),
            PeerOrigin::StaticProfile,
        );

        // MUTATION CHECK: delete the `health.set(...)` seeding in
        // add_peer_runtime and this row is absent, because nothing else inserts
        // before the dial loop runs.
        let snapshot = shared.health.snapshot();
        let peers = snapshot["peers"].as_object().expect("peers is an object");
        assert_eq!(
            peers.len(),
            1,
            "a declared peer must be enumerated before it reports"
        );
        let (name, entry) = peers.iter().next().expect("the declared peer");
        assert_eq!(
            entry["tunnel"], "awaiting_dial",
            "declared peer {name} must start in the honest waiting state"
        );

        // The verdict stays honest: a declared-but-unstarted peer is NEUTRAL, so
        // seeding cannot fabricate a Failing report for a peer that simply has
        // not started yet. Waiting is not failing.
        assert_eq!(shared.health.status(), (false, false));

        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn awaiting_dial_plus_established_is_ok() {
        // A working tunnel plus a parked listener is a fully healthy module: the
        // awaiting_dial peer is neutral and does not degrade the verdict. Before
        // the three-way classification this reported Degraded, because any tunnel
        // that was not literally "established" counted as degraded.
        let health = HealthState::default();
        health.set_established("peer-a", CarrierKind::Tcp);
        health.set("peer-b", "awaiting_dial");
        assert_eq!(health.status(), (false, false));
    }
    #[cfg(test)]
    #[test]
    fn refused_peer_still_fails_when_alone() {
        // A peer this computer refuses, with no working tunnel, is still
        // Failing: the down_count > 0 guard in the Failing verdict is preserved.
        let health = HealthState::default();
        health.set("peer-a", "closed:restore_unconfirmed");
        assert_eq!(health.status(), (true, true));
    }
    #[cfg(test)]
    #[test]
    fn refused_plus_awaiting_dial_is_still_failing() {
        // A refused peer alongside a parked listener is STILL Failing, not
        // Degraded. Reasoning: available == 0 (the refused peer is DOWN and the
        // awaiting_dial peer is only NEUTRAL — neither offers a working tunnel)
        // and down_count > 0 (the refused peer is a real failure). The neutral
        // parked peer does not rescue the verdict: there is no working tunnel and
        // a real failure exists, so the module honestly reports Failing.
        // Neutrality only protects the all-parked idle-listener case, never a
        // module with an actual down peer.
        let health = HealthState::default();
        health.set("peer-a", "closed:restore_unconfirmed");
        health.set("peer-b", "awaiting_dial");
        assert_eq!(health.status(), (true, true));
    }
    #[cfg(test)]
    #[test]
    fn health_snapshot_exposes_closed_gate_and_poisoned_epoch() {
        let health = Arc::new(HealthState::default());
        let peer_key = DeviceKeypair::generate().unwrap().public();
        health.set_established_for_peer(peer_key, "peer-a", CarrierKind::Tcp, true);
        let authority = PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
            peer_key,
            Arc::clone(&health),
            "peer-a".to_string(),
            DEFAULT_MAX_BODY_BYTES,
        ));

        // The operator view must change in the same synchronous transition that closes the gate.
        authority.close("recovery incomplete");
        authority.poison_epoch("poisoned-epoch");
        let snapshot = health.snapshot();
        assert_eq!(snapshot["peers"]["peer-a"]["gate_closed"], true);
        assert_eq!(
            snapshot["peers"]["peer-a"]["gate_closed_reason"],
            "recovery incomplete"
        );
        assert_eq!(
            snapshot["peers"]["peer-a"]["poisoned_ledger_epoch"],
            "poisoned-epoch"
        );
    }
    #[cfg(test)]
    #[test]
    fn ledger_capacity_health_is_informational_and_warns_only_for_defined_conditions() {
        let health = HealthState::default();
        health.set_established("peer-a", CarrierKind::Tcp);
        health.set_ledger_capacity("peer-a", 100, 20, 5);
        let snapshot = health.snapshot();
        let capacity = &snapshot["peers"]["peer-a"]["ledger_capacity"];
        assert_eq!(capacity["capacity_ratio"], 5.0);
        assert_eq!(capacity["guaranteed_concurrent_admissions"], 5);
        assert!(capacity.get("warnings").is_none());
        assert_eq!(health.status(), (false, false));

        health.observe_reservation_driven_ledger_full("peer-a");
        let snapshot = health.snapshot();
        let capacity = &snapshot["peers"]["peer-a"]["ledger_capacity"];
        assert_eq!(capacity["reservation_full_observed"], true);
        assert!(
            capacity.get("warnings").is_none(),
            "capacity equal to the local execution target is not a warning"
        );

        health.set_ledger_capacity("peer-a", 100, 20, 6);
        health.observe_reservation_driven_ledger_full("peer-a");
        let snapshot = health.snapshot();
        assert_eq!(
            snapshot["peers"]["peer-a"]["ledger_capacity"]["warnings"][0],
            "observed_reservation_pressure_below_execution_target"
        );
        assert_eq!(health.status(), (false, false));
    }
    #[cfg(test)]
    #[test]
    fn a_device_whose_changes_are_refused_for_good_degrades_health_until_one_is_admitted() {
        const REASON: &str = "a paired device can't change anything here; its change record is full";
        let health = Arc::new(HealthState::default());
        health.set_established("peer-a", CarrierKind::Tcp);
        health.set_ledger_capacity("peer-a", 100, 20, 5);
        let observer = health
            .ledger_quota_observer(HealthState::test_peer_key_from_name("peer-a"), "peer-a");
        let refuses = |health: &HealthState| {
            health.snapshot()["peers"]["peer-a"]["ledger_capacity"]["refuses_changes"].clone()
        };
        assert_eq!(
            health.snapshot()["peers"]["peer-a"]["ledger_capacity"]["quota_rows"],
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER
        );
        assert_eq!(refuses(&health), false);

        observer.observe_lasting_full();
        assert_eq!(refuses(&health), true);
        assert_eq!(health.status(), (false, true));
        let reason = health
            .issues()
            .degraded
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(reason, [REASON]);

        observer.observe_admitted();
        assert_eq!(refuses(&health), false);
        assert_eq!(health.status(), (false, false));

        observer.observe_lasting_full();
        health.set_ledger_capacity("peer-a", 100, 20, 5);
        assert_eq!(refuses(&health), false, "a new session starts without it");
    }
    #[cfg(test)]
    #[test]
    fn body_cap_above_quota_warns_without_closing_health_gate() {
        let health = HealthState::default();
        health.set_established("peer-a", CarrierKind::Tcp);
        health.set_ledger_capacity("peer-a", 10, 20, 4);
        let snapshot = health.snapshot();
        let capacity = &snapshot["peers"]["peer-a"]["ledger_capacity"];
        assert_eq!(capacity["capacity_ratio"], 0.5);
        assert_eq!(capacity["guaranteed_concurrent_admissions"], 0);
        assert_eq!(
            capacity["warnings"][0],
            "peer_body_cap_exceeds_ledger_byte_quota"
        );
        assert_eq!(snapshot["peers"]["peer-a"]["gate_closed"], false);
        assert_eq!(health.status(), (false, false));
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sentinel_poison_immediately_fences_live_authority_and_health() {
        let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: harness.store.next_seq().unwrap(),
        };
        harness
            .store
            .send_log_intent(
                &harness.peer_fp,
                "peer-incarnation",
                "ledger-peer",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", b"recorded")
            .unwrap();
        let pending = pending_status_queries();
        let pump = spawn_status_result_pump(
            harness.events.take().expect("events not yet taken"),
            Arc::clone(&pending),
        );
        let owner = RecoveryOwner {
            peer_fp: harness.peer_fp.clone(),
            admission: Arc::clone(&harness.admission),
            outbound: Arc::clone(&harness.outbound),
            kept_open: Arc::default(),
        };
        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            "ledger-peer".to_string(),
            harness.handle.clone(),
            pending,
            Some(owner),
        );
        assert_eq!(
            match harness
                .next_peer_frame(Duration::from_secs(30))
                .await
                .header
            {
                FedHeader::EffectStatus { effect } => effect,
                other => panic!("expected sentinel query, got {other:?}"),
            },
            effect
        );
        send_not_found_status_at_epoch(&mut harness, &effect, "ledger-peer", true).await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::CompletePoisoned);

        // Durable poison publication must synchronously revoke the carrying session and status.
        assert!(harness.handle.send(outbound_catalog(99)).await.is_err());
        let snapshot = harness.health.snapshot();
        assert_eq!(snapshot["peers"]["peer"]["gate_closed"], true);
        assert_eq!(
            snapshot["peers"]["peer"]["poisoned_ledger_epoch"],
            "ledger-peer"
        );
        pump.abort();
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn health_snapshot_tracks_active_carrier_only() {
        let health = HealthState::default();
        health.set_established("peer-a", CarrierKind::Tcp);
        let snapshot = health.snapshot();
        assert_eq!(snapshot["peers"]["peer-a"]["tunnel"], "established");
        assert_eq!(snapshot["peers"]["peer-a"]["carrier"], "direct");

        health.set_established("peer-a", CarrierKind::RelayWs);
        let snapshot = health.snapshot();
        assert_eq!(snapshot["peers"]["peer-a"]["carrier"], "relay");
        assert_eq!(snapshot["peers"]["peer-a"]["quantum_safe"], true);

        // The next session is with an older version of the same device.
        let peer = HealthState::test_peer_key_from_name("peer-a");
        health.set_established_for_peer(peer, "peer-a", CarrierKind::RelayWs, false);
        assert_eq!(
            health.snapshot()["peers"]["peer-a"]["quantum_safe"],
            false
        );

        health.set("peer-a", "closed:partition");
        let snapshot = health.snapshot();
        assert!(snapshot["peers"]["peer-a"].get("carrier").is_none());
        assert!(snapshot["peers"]["peer-a"].get("quantum_safe").is_none());
    }
    #[cfg(test)]
    #[tokio::test]
    async fn r1_dormant_close_retains_mutating_intent_for_recovery() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });

        let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let (effect, mutating, _) = take_call(frame);
        assert_eq!(mutating, Some(true));
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert!(
            matches!(
                classify_close(
                    &CloseReason::TransportClosed { code: Some(4000) },
                    CarrierKind::RelayWs,
                ),
                SessionCloseClass::Dormant
            ),
            "the test must enter the same dormant classification as the runtime"
        );

        let _gate = harness
            .link_handle
            .enter_dormant(Instant::now() + Duration::from_secs(5), 64);
        assert!(
            harness.outbound.lock().await.contains_key(&effect),
            "dormant must retain the in-flight reply slot for later recovery"
        );
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent",
            "dormant must not settle or fail an unsettled intent"
        );

        task.abort();
        let _ = task.await;
        harness.outbound.lock().await.remove(&effect);
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn non_dormant_reconnect_recovery_is_synchronous_after_first_session() {
        assert_eq!(
            activation_recovery_for_next_session(false),
            ActivationRecovery::Background,
            "first connect must stay immediate because this run has no prior session to reconcile"
        );
        assert_eq!(
            activation_recovery_for_next_session(true),
            ActivationRecovery::SynchronousReconnect,
            "a non-dormant reconnect must replay recovery before startup traffic"
        );
        let root = temp_dir("recreated-runtime-recovery-classifier");
        let store = FedStore::open(&descriptor(&root)).unwrap();
        let peer_fp = "recreated-runtime-peer";
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .send_log_intent(
                peer_fp,
                INC_B,
                "peer-ledger-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        let fresh_authority = PeerAdmission::new();
        let durable_unsettled = store.send_log_has_unsettled_for_peer(peer_fp).unwrap();
        let sentinel_present = store
            .send_log_has_recorded_for_epoch(peer_fp, "peer-ledger-epoch")
            .unwrap();
        assert_eq!(
            activation_recovery_for_state(
                false,
                durable_unsettled,
                sentinel_present,
                fresh_authority.obligations_clear(),
            ),
            ActivationRecovery::SynchronousReconnect,
            "a recreated runtime must recover durable rows before opening its fresh authority"
        );
        assert_eq!(
            activation_recovery_for_state(false, false, false, false),
            ActivationRecovery::SynchronousReconnect,
            "first-connect recovery-owned guards must force the startup barrier"
        );
        assert!(ActivationRecovery::SynchronousReconnect.is_synchronous());
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn reconnect_classification_skips_the_redundant_sentinel_existence_read() {
        let (root, shared) = catalog_test_shared("reconnect-sentinel-skip", Vec::new());
        let mut manager = registry_test_manager(Arc::clone(&shared));
        let peer_fp = manager.peer().public_key.fingerprint();
        let peer_epoch = "peer-ledger-epoch";
        let sentinel = EffectRef {
            incarnation: shared.store.incarnation().to_string(),
            seq: 1,
        };
        shared
            .store
            .send_log_intent(&peer_fp, INC_B, peer_epoch, &sentinel, "remote", "mutate")
            .unwrap();
        let large_body = vec![0x5a; 1024 * 1024];
        shared
            .store
            .send_log_settle(&sentinel, "response", &large_body)
            .unwrap();

        assert_eq!(shared.store.send_log_sentinel_read_counts(), (0, 0));
        let first_sentinel_present = manager
            .recorded_sentinel_present_for_activation_async(&peer_fp, peer_epoch)
            .await;
        assert!(first_sentinel_present);
        assert_eq!(
            activation_recovery_for_state(false, false, first_sentinel_present, true),
            ActivationRecovery::SynchronousReconnect,
            "a first connect with a recorded sentinel must retain the synchronous barrier"
        );
        assert_eq!(shared.store.send_log_sentinel_read_counts(), (1, 0));

        manager.has_connected_before = true;
        let reconnect_sentinel_present = manager
            .recorded_sentinel_present_for_activation_async(&peer_fp, peer_epoch)
            .await;
        assert!(!reconnect_sentinel_present);
        assert_eq!(
            activation_recovery_for_state(true, false, reconnect_sentinel_present, true),
            ActivationRecovery::SynchronousReconnect,
            "has_connected_before must preserve synchronous recovery without a sentinel scan"
        );
        assert_eq!(
            shared.store.send_log_sentinel_read_counts(),
            (1, 0),
            "ordinary reconnect classification must not touch the durable sentinel"
        );

        drop(manager);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    async fn first_clean_activation_fixture() -> (
        PathBuf,
        Arc<FedStore>,
        ConnectionManager,
        PreparedSession,
        ActivationPeer,
        Arc<HealthState>,
    ) {
        let root = temp_dir("first-clean-activation");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let peer_key = DeviceKeypair::generate().unwrap();
        let local_public = local_key.public();
        let peer_public = peer_key.public();
        let peer_fp = peer_public.fingerprint();
        let raw_profile = format!(
            r#"{{
              "device_key_path": "/tmp/fed-test.key",
              "listen_addr": "127.0.0.1:7841",
              "expose_profiles": {{"test": {{"expose": [{{"module":"remote","tool":"mutate"}}]}}}},
              "peers": [{{
                "name": "peer",
                "public_key_hex": "{}",
                "expose_profile": "test",
                "bind_identity": {{
                  "project_root": ".",
                  "session": "first-clean-activation"
                }}
              }}]
            }}"#,
            peer_public.to_hex()
        );
        let profile = Profile::parse(&raw_profile, local_public).unwrap();
        let peer = Arc::new(
            Profile::parse(&raw_profile, local_public)
                .unwrap()
                .peers
                .into_iter()
                .next()
                .unwrap(),
        );
        let (mut local_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
        let pinned_local = [local_public];
        let (local_noise, peer_noise) = tokio::join!(
            initiate(&mut local_stream, std::sync::Arc::new(local_key.clone()), peer_public),
            respond(&mut peer_stream, std::sync::Arc::new(peer_key.clone()), &pinned_local),
        );
        let (mut local_noise, mut peer_noise) = (local_noise.unwrap(), peer_noise.unwrap());
        let local_hello = params("local", store.incarnation(), &[FEATURE_EFFECTS_V1], 1_000);
        let peer_hello = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let (local_negotiated, peer_negotiated) = tokio::join!(
            exchange_hello(&mut local_stream, &mut local_noise, &local_hello),
            exchange_hello(&mut peer_stream, &mut peer_noise, &peer_hello),
        );
        let local_negotiated = local_negotiated.unwrap();
        let peer_negotiated = peer_negotiated.unwrap();
        let peer_wire = ActivationPeer {
            stream: peer_stream,
            noise: peer_noise,
            records: RecordReader::new(),
            assembler: FrameAssembler::new(peer_negotiated.peer_max_body_bytes as usize),
            pending: VecDeque::new(),
        };

        let health = Arc::new(HealthState::default());
        health.set_for_peer(peer_public, &peer.name, "awaiting_dial");
        let shutdown = CancellationToken::new();
        let shared = Arc::new(Shared {
            settings: None,
            remote_pairing: Default::default(),
            secrets: Default::default(),
            health: Arc::clone(&health),
            shutdown: shutdown.clone(),
            ..Shared::for_test(local_key, profile, Arc::clone(&store), &root)
        });
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let admission = PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
            peer_public,
            Arc::clone(&health),
            peer.name.clone(),
            DEFAULT_MAX_BODY_BYTES,
        ));
        let runtime = PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        };
        let manager = ConnectionManager::new(runtime);
        let durable_unsettled = store.send_log_has_unsettled_for_peer(&peer_fp).unwrap();
        let sentinel_present = store
            .send_log_has_recorded_for_epoch(&peer_fp, &local_negotiated.peer_ledger_epoch)
            .unwrap();
        let recovery = activation_recovery_for_state(
            manager.has_connected_before,
            durable_unsettled,
            sentinel_present,
            manager.link.admission.obligations_clear(),
        );
        assert_eq!(recovery, ActivationRecovery::Background);
        let prepared = PreparedSession {
            limits: None,
            settled_hello_log: None,
            remote_pairing_generation: None,
            stream: Box::new(local_stream),
            noise: local_noise,
            negotiated: local_negotiated,
            ours: local_hello,
            candidate: SessionCandidate {
                connection_attempt_id_hex: None,
                initiator_pubkey: local_public,
            },
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            own_record_hello: OwnRecordHello::default(),
        };
        (root, store, manager, prepared, peer_wire, health)
    }
    /// A phone's session ends, either because the phone went to sleep or by a
    /// rotation that no new session follows. Health stays `ok` from the live
    /// session until this computer waits for the phone's next dial.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn health_stays_ok_when_a_phones_session_ends_and_its_grace_time_passes() {
        #[track_caller]
        fn assert_ok_in(health: &HealthState, tunnel: &str) {
            let label = health.snapshot()["peers"]["peer"]["tunnel"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(label.starts_with(tunnel), "{label} is not {tunnel}");
            assert_eq!(health.status(), (false, false), "health in {label}");
        }

        for rotation in [false, true] {
            let (root, store, mut manager, prepared, mut peer, health) =
                first_clean_activation_fixture().await;
            let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
            entry.device_class = Some(DeviceClass::Phone);
            manager.link.admission.publish_roster_entry(entry);
            let (mut active, mut dormant) = (None, None);
            manager
                .admit_prepared(&mut active, &mut dormant, prepared)
                .await;
            let session = manager
                .take_active_session(&mut active)
                .expect("the phone's session must activate");
            assert_ok_in(&health, "established");

            if rotation {
                let bye = serde_json::json!({"type": "bye", "code": FED_REKEY_BYE});
                let bye = encode_frame(&serde_json::to_vec(&bye).unwrap(), &[]).unwrap();
                peer.noise.send_all(&mut peer.stream, &bye).await.unwrap();
            }
            let _open = rotation.then_some(peer);
            let reason = session.task.await.unwrap();
            assert_ok_in(&health, "closed:");
            let class = manager.after_session_close(&reason, session.carrier).await;
            assert_ok_in(&health, "closed:");
            if rotation {
                assert!(matches!(class, SessionCloseClass::Rotation), "{reason:?}");
                let started = tokio::time::Instant::now();
                let mut waiting = manager.enter_dormant(session.negotiated);
                assert_ok_in(&health, "dormant");
                while let DormantTransition::Remain(state) = manager.run_dormant_turn(waiting).await
                {
                    assert_ok_in(&health, "dormant");
                    waiting = state;
                }
                let grace = Duration::from_millis(manager.peer().reconnect_grace_ms);
                assert!(started.elapsed() + Duration::from_secs(1) >= grace);
                assert_ok_in(&health, "closed:dormant_grace_elapsed");
            }
            let parked = timeout(
                Duration::from_secs(1),
                manager.next_connection(&CandidateSet::default()),
            )
            .await;
            assert!(parked.is_err(), "the manager must wait for the phone's dial");
            assert_ok_in(&health, "awaiting_dial");

            drop((manager, store));
            std::fs::remove_dir_all(root).ok();
        }
    }
    /// A computer that disappears while a new session with it is still being
    /// activated is only absent: health must not stay failing until it returns.
    #[cfg(test)]
    #[tokio::test]
    async fn health_stays_ok_when_a_computer_leaves_during_activation() {
        let (root, store, mut manager, prepared, peer, health) =
            first_clean_activation_fixture().await;
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = Some(DeviceClass::Computer);
        manager.link.admission.publish_roster_entry(entry);
        // An unanswered request from an earlier session makes activation wait
        // for the peer's answer, which never comes.
        store
            .send_log_intent(
                &manager.peer().public_key.fingerprint(),
                INC_B,
                &prepared.negotiated.peer_ledger_epoch,
                &EffectRef {
                    incarnation: store.incarnation().to_string(),
                    seq: 1,
                },
                "remote",
                "mutate",
            )
            .unwrap();
        drop(peer);
        let session = manager
            .activate_prepared_with_recovery(
                prepared,
                ActivationRecovery::SynchronousReconnect,
                None,
            )
            .await;
        assert!(session.is_none(), "activation must fail without the peer");
        let snapshot = health.snapshot();
        assert_eq!(
            snapshot["peers"]["peer"]["gate_closed_reason"],
            "peer session closed"
        );
        assert_eq!(health.status(), (false, false));

        drop((manager, store));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn devices_read_roster_trust_and_live_health_have_one_source() {
        let (root, _store, manager, _prepared, _wire, health) =
            first_clean_activation_fixture().await;
        health.set_computer_for_peer(manager.peer().public_key, &manager.peer().name, false);
        let shared = Arc::clone(&manager.runtime.shared);
        let (_, _, inventory) = build_runtimes_with_control(Arc::clone(&shared));
        let key = manager.peer().public_key;
        // The durable projection deliberately disagrees with the live cache.
        shared
            .store
            .roster_upsert(key, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        for (index, (provenance, trust)) in [
            (Provenance::Local(LocalTrust::Verified), "verified"),
            (Provenance::Local(LocalTrust::Pending), "suspended"),
            (Provenance::Local(LocalTrust::Revoked), "suspended"),
            (Provenance::OrgGrant(OrgMembership::Member), "verified"),
            (Provenance::OrgGrant(OrgMembership::Suspended), "suspended"),
            (Provenance::OrgGrant(OrgMembership::Dissolved), "suspended"),
            (
                Provenance::OrgGrant(OrgMembership::Tombstoned),
                "tombstoned",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let mut entry = RosterEntry::local(LocalTrust::Pending, index as u64 + 2);
            entry.provenance = provenance;
            entry.device_class = Some(DeviceClass::Sim);
            shared.roster.publish(key, entry);
            health.set_established_for_peer(key, "peer", CarrierKind::RelayWs, true);
            health.subscription_opened_for_peer(key);
            let reply = inventory.devices_read().unwrap();
            let row = &reply["devices"][0];
            assert_eq!(reply["devices"].as_array().unwrap().len(), 1);
            assert_eq!(row["trust"], trust);
            assert_eq!(row["device_class"], "sim");
            assert_eq!(row["carrier"], "relay");
            let source = health.snapshot();
            for field in [
                "tunnel",
                "carrier",
                "since_unix_ms",
                "last_seen_unix_ms",
                "subscriptions_live",
            ] {
                assert_eq!(
                    row[field], source["peers"]["peer"][field],
                    "{field} must use health"
                );
            }
            health.set_dormant_for_peer(key, "peer", Instant::now() + Duration::from_secs(30));
            let dormant = inventory.devices_read().unwrap();
            assert_eq!(dormant["devices"][0]["tunnel"], "dormant");
            assert!(dormant["devices"][0].get("carrier").is_none());
            assert!(dormant["devices"][0]["last_seen_unix_ms"].is_null());
        }
        for (index, (class, label)) in [
            (Some(DeviceClass::Phone), "phone"),
            (Some(DeviceClass::Sim), "sim"),
            (Some(DeviceClass::App), "app"),
            (Some(DeviceClass::Computer), "computer"),
            (None, "unknown"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut entry = RosterEntry::local(LocalTrust::Verified, 100 + index as u64);
            entry.device_class = class;
            shared.roster.publish(key, entry);
            assert_eq!(
                inventory.devices_read().unwrap()["devices"][0]["device_class"],
                label
            );
        }
        for (state, expected) in [
            ("dialing", "dialing"),
            ("awaiting_dial", "awaiting_dial"),
            ("closed:stale", "closed:stale"),
            ("unpaired", "closed:unpaired"),
            (FED_SUSPENDED_BYE, "closed:fed_suspended"),
        ] {
            health.set_for_peer(key, "peer", state);
            let reply = inventory.devices_read().unwrap();
            assert_eq!(reply["devices"][0]["tunnel"], expected);
            assert!(reply["devices"][0].get("carrier").is_none());
        }
        shared
            .store
            .rdv_append_tombstone(&supersession_tombstone_for_retry_test(key, "retired", 1, 1))
            .unwrap();
        assert_eq!(
            inventory.devices_read().unwrap()["devices"][0]["trust"],
            "tombstoned",
            "durable tombstone overrides verified roster"
        );
        // Peers that are only on the roster are still listed, even with no
        // profile or runtime. One that waits for a pairing is listed only if it
        // was paired before, which its class says: nobody paired the other one.
        let extra = DeviceKeypair::generate().unwrap().public();
        let mut paired_before = RosterEntry::local(LocalTrust::Pending, 1);
        paired_before.device_class = Some(DeviceClass::Phone);
        shared.roster.publish(extra, paired_before);
        let never_paired = DeviceKeypair::generate().unwrap().public();
        shared
            .roster
            .publish(never_paired, RosterEntry::local(LocalTrust::Pending, 1));
        let reply = inventory.devices_read().unwrap();
        assert_eq!(reply["devices"].as_array().unwrap().len(), 2);
        let row = reply["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["fingerprint"] == extra.fingerprint())
            .unwrap();
        assert_eq!(row["name"], extra.fingerprint());
        assert_eq!(row["device_class"], "phone");
        assert_eq!(row["trust"], "suspended");
        assert_eq!(row["tunnel"], "closed:not_running");
        assert_eq!(row["since_unix_ms"], 0);
        assert!(row.get("carrier").is_none());
        inventory
            .router
            .publish_tombstone(extra, Some(1), "retired-extra");
        let reply = inventory.devices_read().unwrap();
        let row = reply["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["fingerprint"] == extra.fingerprint())
            .unwrap();
        assert_eq!(
            row["trust"], "tombstoned",
            "transient tombstone is visible before durability"
        );
        shared.shutdown.cancel();
        drop((inventory, manager, _store, shared));
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn device_policy_health_does_not_keep_runtime_and_store_alive() {
        let (root, shared) = catalog_test_shared("device-policy-ownership", vec![]);
        let health = Arc::clone(&shared.health);
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        let runtime_lifetime = Arc::downgrade(&runtime);
        let store_lifetime = Arc::downgrade(&shared.store);
        let worker = runtime.spawn_device_configuration_changes(0);
        shared.shutdown.cancel();
        worker.await.unwrap();
        drop((runtime, shared));
        assert!(
            runtime_lifetime.upgrade().is_none(),
            "health must not retain its owning runtime"
        );
        assert!(
            store_lifetime.upgrade().is_none(),
            "dropping runtime owners must close the store even while health is retained"
        );
        drop(health);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn devices_read_groups_follow_committed_device_policy() {
        let (root, _store, manager, _prepared, _wire, health) =
            first_clean_activation_fixture().await;
        let shared = Arc::clone(&manager.runtime.shared);
        let (_, _, inventory) = build_runtimes_with_control(Arc::clone(&shared));
        let key = manager.peer().public_key;
        let boot = serde_json::json!({
            "device_key_path": "/tmp/fed-test.key",
            "listen_addr": "127.0.0.1:7841",
            "expose_profiles": {
                "test": {"expose": [{"module": "remote", "tool": "mutate"}]}
            },
            "peers": [{
                "name": "peer",
                "public_key_hex": key.to_hex(),
                "expose_profile": "test",
                "bind_identity": {"project_root": ".", "session": "first-clean-activation"}
            }]
        })
        .to_string();
        let worker = inventory.watch_device_configuration(0, Duration::from_secs(3600));
        let boot = Profile::parse(&boot, shared.keypair.public()).unwrap();
        shared.store.edit_device_configuration(|state| {
            *state = crate::store::DeviceConfiguration::from_profile(&boot);
            Ok(())
        }).unwrap();
        timeout(Duration::from_secs(30), async {
            while health.expose_profiles() != Some(vec![("test".into(), 1, 1)]) {
                tokio::task::yield_now().await;
            }
        }).await.expect("initial permission group not applied");
        assert_eq!(
            inventory.devices_read().unwrap()["self"]["expose_profiles"],
            serde_json::json!([
                {"name":"test","operation_count":1,"peers_using":1}
            ])
        );

        shared.store.edit_device_configuration(|state| {
            state.groups.insert("reloaded".into(), crate::store::PermissionGroup {
                expose: vec![
                    serde_json::json!({"module":"remote","tool":"read"}),
                    serde_json::json!({"module":"remote","tool":"write"}),
                ],
                share_operations: Vec::new(),
            });
            Ok(())
        }).unwrap();
        timeout(Duration::from_secs(30), async {
            while health.expose_profiles() != Some(vec![("reloaded".into(), 2, 0), ("test".into(), 1, 1)]) {
                tokio::task::yield_now().await;
            }
        }).await.expect("new permission group not applied");

        assert_eq!(
            inventory.devices_read().unwrap()["self"]["expose_profiles"],
            serde_json::json!([
                {"name":"reloaded","operation_count":2,"peers_using":0},
                {"name":"test","operation_count":1,"peers_using":1}
            ]),
            "the same runtime reports the permission groups accepted from the store"
        );
        shared.shutdown.cancel();
        worker.await.unwrap();
        drop(inventory);
        drop(health);
        drop(manager);
        drop(shared);
        drop(_store);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn devices_read_last_seen_is_wired_to_the_authenticated_driver() {
        let (root, _store, mut manager, prepared, mut wire, health) =
            first_clean_activation_fixture().await;
        let shared = Arc::clone(&manager.runtime.shared);
        let (_, _, inventory) = build_runtimes_with_control(Arc::clone(&shared));
        shared.roster.publish(
            manager.peer().public_key,
            RosterEntry::local(LocalTrust::Verified, 1),
        );
        let active = manager
            .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
            .await
            .unwrap();
        assert!(inventory.devices_read().unwrap()["devices"][0]["last_seen_unix_ms"].is_null());
        let peer = manager.peer().public_key;
        assert!(!inventory.peer_connection(peer).connected);
        // The manager's connection loop does this; the test activates directly.
        shared.register_active_peer(manager.peer());
        let live = inventory.peer_connection(peer);
        assert!(live.connected);
        assert_eq!(live.last_seen_ms, None);
        let keepalive =
            fed_core::frame::encode_frame(&fed_core::session::keepalive_header(None), &[]).unwrap();
        wire.noise
            .send_chunk(&mut wire.stream, &keepalive)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while health.snapshot()["peers"]["peer"]["last_seen_unix_ms"].is_null() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("authenticated driver must publish last_seen");
        let seen = inventory.devices_read().unwrap()["devices"][0]["last_seen_unix_ms"].clone();
        assert!(seen.as_u64().unwrap() > 0);
        assert_eq!(inventory.peer_connection(peer).last_seen_ms, seen.as_u64());
        health.set("peer", "dialing");
        health.set_dormant("peer", Instant::now() + Duration::from_secs(30));
        assert_eq!(
            inventory.devices_read().unwrap()["devices"][0]["last_seen_unix_ms"],
            seen,
            "state changes must preserve, not renew, last_seen"
        );
        shared.shutdown.cancel();
        shared.unregister_active_peer(manager.peer());
        manager.close_active_for_shutdown(Some(active), None).await;
        let closed = inventory.peer_connection(peer);
        assert!(!closed.connected);
        assert_eq!(closed.last_seen_ms, seen.as_u64());
        drop((inventory, _store, shared));
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn first_clean_activation_does_not_reconcile_a_live_armed_intent() {
        let (root, store, mut manager, prepared, mut peer_wire, health) =
            first_clean_activation_fixture().await;
        let peer_fp = manager.peer().public_key.fingerprint();
        let shutdown = manager.runtime.shared.shutdown.clone();
        let recovery = ActivationRecovery::Background;
        let active = manager
            .activate_prepared_with_recovery(prepared, recovery, None)
            .await
            .expect("clean first activation must install");

        let handler = Arc::new(ReexportHandler {
            session: manager.link.session.clone(),
            admission: Arc::clone(&manager.link.admission),
            settings: manager.runtime.shared.settings.clone(),
            health: Arc::clone(&health),
            peer_name: "peer".to_string(),
            outbound: Arc::clone(&manager.link.outbound),
            store: Arc::clone(&store),
            peer_fp: peer_fp.clone(),
            remote_module: "remote".to_string(),
            route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
            route_claims: StdMutex::default(),
            claim_names: None,
            vault_callers: StdMutex::new(HashSet::new()),
            tool_modes: HashMap::from([("mutate".to_string(), WireExecutionMode::Mutating)]),
            ops_modes: HashMap::new(),
                watch_ops: HashSet::new(),
            mutating_lane: Arc::clone(&manager.runtime.mutating_lane),
            live_recovery: manager.link.live_recovery(),
            deadline_ms: 5_000,
            provider_generation: 0,
            metadata_parse_count: AtomicU64::new(0),
        });
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeTransmitTokenMint, move || {
                let _ = entered_tx.send(());
                release_rx.recv().expect("transmit release dropped");
            });
        let call = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        entered_rx.await.unwrap();
        let rows = store.send_log_unsettled_for_peer(&peer_fp).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "intent");
        assert!(
            peer_wire
                .no_effect_frame_for(Duration::from_millis(100))
                .await,
            "a clean first activation must not reconcile or transmit the parked live intent"
        );

        release_tx.send(()).unwrap();
        let frame = peer_wire.next_effect_frame(Duration::from_secs(30)).await;
        let effect = match frame.header {
            FedHeader::Call {
                effect,
                mutating: Some(true),
                ..
            } => effect,
            other => panic!("expected exactly one mutating call, got {other:?}"),
        };
        peer_wire.send_terminal(&effect, b"recorded").await;
        assert_eq!(
            call.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"recorded".to_vec())
        );
        assert_eq!(
            store.send_log_get(&effect).unwrap().unwrap().state,
            "recorded"
        );
        assert!(
            peer_wire
                .no_effect_frame_for(Duration::from_millis(100))
                .await,
            "the parked mutation must produce neither a duplicate call nor effect_status"
        );

        peer_wire.send_bye().await;
        timeout(Duration::from_secs(30), active.task)
            .await
            .expect("activated session did not close")
            .unwrap();
        shutdown.cancel();
        drop(manager);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// Recovery settles rows in the order of their answers, so some can be
    /// settled while an earlier one is still open. A new change waits for all.
    #[cfg(test)]
    #[tokio::test]
    async fn no_new_change_goes_out_while_one_row_is_open() {
        let (root, store, mut manager, prepared, mut peer_wire, health) =
            first_clean_activation_fixture().await;
        let peer_fp = manager.peer().public_key.fingerprint();
        let shutdown = manager.runtime.shared.shutdown.clone();
        let epoch = prepared.negotiated.peer_ledger_epoch.clone();
        let effects: Vec<_> = (0..3)
            .map(|_| {
                let effect = EffectRef {
                    incarnation: store.incarnation().to_string(),
                    seq: store.next_seq().unwrap(),
                };
                store
                    .send_log_intent(&peer_fp, INC_B, &epoch, &effect, "remote", "mutate")
                    .unwrap();
                effect
            })
            .collect();
        let handler = Arc::new(ReexportHandler {
            session: manager.link.session.clone(),
            admission: Arc::clone(&manager.link.admission),
            settings: manager.runtime.shared.settings.clone(),
            health: Arc::clone(&health),
            peer_name: "peer".to_string(),
            outbound: Arc::clone(&manager.link.outbound),
            store: Arc::clone(&store),
            peer_fp: peer_fp.clone(),
            remote_module: "remote".to_string(),
            route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
            route_claims: StdMutex::default(),
            claim_names: None,
            vault_callers: StdMutex::new(HashSet::new()),
            tool_modes: HashMap::from([("mutate".to_string(), WireExecutionMode::Mutating)]),
            ops_modes: HashMap::new(),
            watch_ops: HashSet::new(),
            mutating_lane: Arc::clone(&manager.runtime.mutating_lane),
            live_recovery: manager.link.live_recovery(),
            deadline_ms: 60_000,
            provider_generation: 0,
            metadata_parse_count: AtomicU64::new(0),
        });

        let mut call = None;
        let answers = async {
            for effect in &effects {
                let frame = peer_wire.next_effect_frame(Duration::from_secs(30)).await;
                assert!(
                    matches!(&frame.header, FedHeader::EffectStatus { effect: asked } if asked == effect),
                    "expected the question about {effect:?}, got {:?}",
                    frame.header
                );
            }
            let waiting = call.insert(tokio::spawn(async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }));
            for (index, effect) in effects.iter().enumerate().rev() {
                assert!(
                    peer_wire
                        .no_effect_frame_for(Duration::from_millis(100))
                        .await,
                    "a change went out while {} rows were open",
                    index + 1
                );
                assert!(!waiting.is_finished(), "the change waits");
                let header = effect_status_result_header(
                    &effect.incarnation,
                    effect.seq,
                    &epoch,
                    EffectStatusKind::NotFound,
                    None,
                    false,
                    true,
                );
                peer_wire
                    .noise
                    .send_all(&mut peer_wire.stream, &encode_frame(&header, &[]).unwrap())
                    .await
                    .unwrap();
                timeout(Duration::from_secs(30), async {
                    while store.send_log_get(effect).unwrap().unwrap().state != "not_sent" {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("each row settles with its own answer");
            }
        };
        let (active, ()) = tokio::join!(
            manager.activate_prepared_with_recovery(
                prepared,
                ActivationRecovery::SynchronousReconnect,
                None,
            ),
            answers,
        );
        let active = active.expect("the session must activate once every row is settled");
        let frame = peer_wire.next_effect_frame(Duration::from_secs(30)).await;
        let FedHeader::Call { effect, .. } = frame.header else {
            panic!("expected the change, got {:?}", frame.header);
        };
        assert!(effect.seq > effects[2].seq);
        peer_wire.send_terminal(&effect, b"recorded").await;
        assert_eq!(
            call.unwrap().await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"recorded".to_vec())
        );

        peer_wire.send_bye().await;
        timeout(Duration::from_secs(30), active.task)
            .await
            .expect("activated session did not close")
            .unwrap();
        shutdown.cancel();
        drop((manager, store));
        std::fs::remove_dir_all(root).ok();
    }
    // This unit test drives reconcile_peer directly: it proves that recovery
    // emits an effect_status query for an unsettled row and settles from
    // the answer. It does NOT prove that PeerSession::run holds catalog/call
    // traffic behind the SynchronousReconnect startup barrier; that ordering
    // path needs Shared plus a live daemon and is covered by the
    // integration-level settle-on-reconnect test suite.
    #[cfg(test)]
    #[tokio::test]
    async fn peer_session_close_event_cancels_pending_status_query() {
        async fn assert_close_cancels(startup: bool) {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let pending = pending_status_queries();
            let effect = EffectRef {
                incarnation: INC_B.to_string(),
                seq: if startup { 71 } else { 72 },
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            pending.lock().await.insert(effect, reply_tx);
            let (startup_barrier, _barrier_guard) = if startup {
                let (barrier_tx, barrier_rx) = oneshot::channel();
                (
                    Some(StartupBarrier {
                        done: barrier_rx,
                        pending_status: Arc::clone(&pending),
                    }),
                    Some(barrier_tx),
                )
            } else {
                (None, None)
            };
            let (session, events, _dispatch, link) = harness.peer_session(startup_barrier, None);
            if !startup {
                link.pending_status
                    .lock()
                    .await
                    .extend(pending.lock().await.drain());
            }
            let session_task = tokio::spawn(session.run(events));
            tokio::task::yield_now().await;
            harness.send_peer_bye("test_session_close").await;

            // Both real PeerSession loops must wake reconciliation when the session closes.
            assert!(timeout(Duration::from_secs(30), reply_rx)
                .await
                .expect("pending reconciliation was not cancelled promptly")
                .is_err());
            timeout(Duration::from_secs(30), session_task)
                .await
                .expect("peer session did not observe close")
                .unwrap();
            harness.cleanup();
        }

        assert_close_cancels(true).await;
        assert_close_cancels(false).await;
    }
    #[cfg(test)]
    #[tokio::test]
    async fn reconcile_peer_emits_effect_status_query_for_unsettled_rows() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let pump = spawn_status_result_pump(
            harness.events.take().expect("events not yet taken"),
            Arc::clone(&pending),
        );
        let recovery_effect = insert_unsettled_effect(&harness, 99);

        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            "peer-ledger-epoch".to_string(),
            harness.handle.clone(),
            Arc::clone(&pending),
            None,
        );
        let query = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(matches!(
            query.header,
            FedHeader::EffectStatus { effect: ref queried } if queried == &recovery_effect
        ));

        send_not_found_status(&mut harness, &recovery_effect, true).await;
        timeout(Duration::from_secs(30), recovery)
            .await
            .expect("recovery should finish")
            .unwrap();
        assert_eq!(
            harness
                .store
                .send_log_get(&recovery_effect)
                .unwrap()
                .unwrap()
                .state,
            "not_sent",
            "a complete NotFound answer should settle the recovered row"
        );
        pump.abort();
        harness.cleanup();
    }
    // R2 (double-reconnect racing recovery must not double-run reconcile).
    // Unit-reachable proof is STRUCTURAL: recovery_barrier holds the per-peer
    // recovery_lock across reconcile_peer, so a second concurrent barrier for
    // the same peer blocks on that lock. Driving two real concurrent reconnects
    // needs a ConnectionManager (behind a live daemon Shared) plus a WsCarrier
    // that can re-emit a 4000 close — E/H-tier, exercised for real by the H
    // idle-teardown-mid-effect drill. Here we assert the ordering invariant the
    // lock guarantees: the lock is taken BEFORE reconciliation begins.
    #[cfg(test)]
    #[tokio::test]
    async fn r2_recovery_barrier_takes_lock_before_reconcile() {
        let lock = Arc::new(Mutex::new(()));
        let first = RecoveryPermit::acquire(Arc::clone(&lock)).await;
        let (entered_tx, mut entered_rx) = oneshot::channel();
        let contender = tokio::spawn(async move {
            let _second = RecoveryPermit::acquire(lock).await;
            let _ = entered_tx.send(());
        });

        // The final scan and every competing reconcile share one exclusive permit.
        assert!(timeout(Duration::from_millis(50), &mut entered_rx)
            .await
            .is_err());
        drop(first);
        timeout(Duration::from_secs(30), entered_rx)
            .await
            .unwrap()
            .unwrap();
        contender.await.unwrap();
    }
    // ConnectionManager::run_dormant_turn owns the race between grace expiry and
    // reconnect. This test exercises the slot only: reconnect installs one live
    // handle and expiry leaves none. It does not exercise provider retention or
    // the reconnect timer against a live relay.
    #[cfg(test)]
    #[tokio::test]
    async fn r3_dormant_resolution_has_single_visible_slot_outcome() {
        for promote_wins in [true, false] {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let link = PeerLinkHandle::new();
            let (grace, wait_budget) = if promote_wins {
                (Duration::from_secs(60), Duration::from_secs(30))
            } else {
                (Duration::from_secs(5), Duration::from_secs(2))
            };
            let gate = link.enter_dormant(Instant::now() + grace, 1);
            let parked = tokio::spawn({
                let link = link.clone();
                async move {
                    link.send_with_deadline(outbound_catalog(301), wait_budget)
                        .await
                }
            });
            wait_for_parked(&gate, 1).await;

            if promote_wins {
                link.install(harness.handle.clone());
                assert!(
                    link.current().is_some(),
                    "promote winner must install exactly one live handle"
                );
                parked.await.unwrap().unwrap();
                let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
                assert!(matches!(
                    frame.header,
                    FedHeader::Catalog { generation: 301 }
                ));
            } else {
                link.clear();
                assert!(
                    link.current().is_none(),
                    "expiry winner must leave no live handle installed"
                );
                assert_eq!(parked.await.unwrap(), Err(PeerLinkSendError::Closed));
            }
            harness.cleanup();
        }
    }
    #[cfg(test)]
    struct RelayManagerFixture {
        root: PathBuf,
        shared: Arc<Shared>,
        manager: ConnectionManager,
        peer_key: DeviceKeypair,
        accepted_tx: mpsc::Sender<AcceptedConnection>,
        control_tx: mpsc::Sender<PeerControl>,
    }
    #[cfg(test)]
    fn dormant_relay_test_manager(label: &str) -> RelayManagerFixture {
        let (root, shared) = catalog_test_shared(label, Vec::new());
        let peer_key = DeviceKeypair::generate().unwrap();
        let peer = Arc::new(peer_for_tombstone_test(peer_key.public()));
        let admission = PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
            peer_key.public(),
            Arc::clone(&shared.health),
            peer.name.clone(),
            DEFAULT_MAX_BODY_BYTES,
        ));
        admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
        let (accepted_tx, accepted_rx) = mpsc::channel(1);
        let (control_tx, control_rx) = mpsc::channel(1);
        let manager = ConnectionManager::new(PeerRuntime {
            shared: Arc::clone(&shared),
            peer,
            origin: PeerOrigin::StaticProfile,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        });
        RelayManagerFixture {
            root,
            shared,
            manager,
            peer_key,
            accepted_tx,
            control_tx,
        }
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepted_hello_logs_remote_peer_address() {
        let mut fixture = dormant_relay_test_manager("hello-remote-endpoint");
        let peer_public = fixture.peer_key.public();
        let peer_fingerprint = peer_public.fingerprint();
        let peer_name = format!("hello-remote-endpoint-{peer_fingerprint}");
        fixture.manager.runtime.peer = Arc::new(Peer {
            name: peer_name.clone(),
            ..(*fixture.manager.runtime.peer).clone()
        });
        fixture
            .shared
            .store
            .roster_commit(peer_public, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        let router = AcceptRouter::new(Arc::clone(&fixture.shared.store));
        router.register(peer_public, fixture.accepted_tx.clone());

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let local_key = Arc::clone(&fixture.shared.keypair);
        let local_public = local_key.public();
        let accept_router = router.clone();
        let accept_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let noise = respond(&mut stream, std::sync::Arc::new(local_key.clone()), &[peer_public])
                .await
                .unwrap();
            accept_router.route_task(stream, noise).await.unwrap();
        });
        let peer_key = fixture.peer_key;
        let peer_task = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let remote_addr = stream.local_addr().unwrap();
            let mut noise = initiate(&mut stream, std::sync::Arc::new(peer_key.clone()), local_public)
                .await
                .unwrap();
            let peer_hello = params("remote-endpoint-test", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
            exchange_hello(&mut stream, &mut noise, &peer_hello)
                .await
                .unwrap();
            remote_addr
        });

        let raw = match timeout(
            Duration::from_secs(30),
            fixture.manager.next_connection(&CandidateSet::default()),
        )
        .await
        .expect("accepted socket did not reach the connection manager")
        {
            DialAttempt::Connected(raw) => *raw,
            _ => panic!("expected accepted connection"),
        };
        let mark = crate::rdv_control::install_test_logger();
        let prepared = timeout(
            Duration::from_secs(30),
            fixture.manager.prepare_session(raw),
        )
        .await
        .expect("inbound hello did not complete")
        .expect("inbound hello was refused");
        drop(prepared);
        let remote_addr = timeout(Duration::from_secs(30), peer_task)
            .await
            .expect("peer hello task did not complete")
            .unwrap();
        timeout(Duration::from_secs(30), accept_task)
            .await
            .expect("accept route task did not complete")
            .unwrap();

        let hello_line = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .find(|record| {
                record.target == "runtime"
                    && record.level == tracing::Level::INFO
                    && record.message.starts_with("the hello with a peer settled ")
                    && record.message.contains(&peer_name)
            })
            .expect("completed inbound hello was not logged");
        assert!(
            hello_line.message.contains(&format!("from {remote_addr}")),
            "inbound hello log did not contain the accepted socket address: {}",
            hello_line.message
        );

        fixture.shared.shutdown.cancel();
        drop(router);
        std::fs::remove_dir_all(fixture.root).ok();
    }
    #[cfg(test)]
    fn dormant_relay_state(manager: &ConnectionManager, deadline: Instant) -> DormantPeerState {
        manager.runtime.shared.health.set_dormant_for_peer(
            manager.peer().public_key,
            &manager.peer().name,
            deadline,
        );
        DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: negotiated_for_incarnation(INC_B),
            demand_gate: manager.link.enter_dormant(deadline, 1),
        }
    }
    #[cfg(test)]
    fn dormant_relay_ticket(peer: PublicKey) -> RelayGrantTicket {
        crate::rdv_relay::relay_ticket_for_test(
            "test-account".to_string(),
            "ws://127.0.0.1:1".to_string(),
            true,
            fed_core::rdv::RelayGrant {
                of_seq: None,
                server_seq: DecimalString::from(1),
                pipe_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
                relay_url: "ws://127.0.0.1:1/v1/pipe/01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
                pipe_token: "test-token".to_string(),
                side: fed_core::rdv::PipeSide::B,
                peer: peer.to_hex(),
                issued_at_ms: DecimalString::from(1),
                expires_at_ms: DecimalString::from(60_001),
            },
        )
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn relay_receipt_wait_does_not_block_async_heartbeat() {
        let (root, shared) = catalog_test_shared("relay-receipt-progress", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        let mut peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        let (park, progress) = super::async_progress_probe::probe();
        shared
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::RdvRelayAttemptWrite, park);
        let work =
            tokio::spawn(
                async move { runtime.apply_relay_grant(dormant_relay_ticket(peer)).await },
            );
        let progressed = progress.await.unwrap();
        work.await.unwrap();
        assert!(
            progressed,
            "relay receipt blocked the async heartbeat until the store was released"
        );
        assert!(
            matches!(peer_runtime.control_rx.recv().await, Some(PeerControl::RelayGrant(ticket)) if ticket.receipt().relay_attempt_row_id().is_none())
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn relay_attempt_stamp_write_failure_does_not_fail_dial() {
        let root = temp_dir("relay-attempt-stamp-failure");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut ticket = crate::rdv_relay::relay_ticket_for_test(
            "test-account".to_string(),
            format!("ws://{address}"),
            true,
            fed_core::rdv::RelayGrant {
                of_seq: None,
                server_seq: DecimalString::from(1),
                pipe_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
                relay_url: format!("ws://{address}/v1/pipe/01ARZ3NDEKTSV4RRFFQ69G5FAV"),
                pipe_token: base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    b"test-token",
                ),
                side: fed_core::rdv::PipeSide::A,
                peer: peer.public().to_hex(),
                issued_at_ms: DecimalString::from(1),
                expires_at_ms: DecimalString::from(4_102_444_800_000_u64),
            },
        );
        capture_relay_attempt_receipt(&store, &mut ticket);
        assert!(ticket.receipt().relay_attempt_row_id().is_some());
        store.fault_hooks().arm(FaultPoint::RdvRelayAttemptWrite);
        let relay_connect = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
        });

        let result = timeout(
            Duration::from_secs(30),
            ConnectionManager::relay_ticket_to_raw(
                &Arc::new(local.clone()),
                &store,
                peer.public(),
                ticket,
                None,
                CandidateSource::LiveOffer,
                None,
            ),
        )
        .await
        .expect("dial must continue to the relay despite a stamp-write failure");
        assert!(
            result.is_none(),
            "the test relay intentionally closes the dial"
        );
        timeout(Duration::from_secs(30), relay_connect)
            .await
            .expect("relay never received the dial after the stamp-write failure")
            .unwrap();
        assert!(
            store.rdv_relay_attempts().unwrap()[0]
                .local_dial_started_at_ms
                .is_none(),
            "the injected write failure must affect only the diagnostic stamp"
        );
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    fn peer_link_is(link: &PeerLink, expected: &str) -> bool {
        matches!(
            (
                &*link
                    .session
                    .state
                    .lock()
                    .expect("peer link session slot poisoned"),
                expected
            ),
            (PeerLinkState::Down, "down")
                | (PeerLinkState::Dormant(_), "dormant")
                | (PeerLinkState::Active { .. }, "active")
        )
    }
    #[cfg(test)]
    async fn relay_target_raw_connection(
        manager: &ConnectionManager,
        peer_key: DeviceKeypair,
    ) -> (RawConnection, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let local_key = Arc::clone(&manager.runtime.shared.keypair);
        let local_public = local_key.public();
        let peer_public = peer_key.public();
        let peer_params = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let peer_task = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut noise = initiate(&mut stream, std::sync::Arc::new(peer_key.clone()), local_public)
                .await
                .unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &peer_params)
                .await
                .unwrap();
            let session = close_task_from_driver(Box::new(stream), noise, negotiated, peer_params);
            let _ = session.await;
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let noise = respond(&mut stream, std::sync::Arc::new(local_key.clone()), &[peer_public])
            .await
            .unwrap();
        (
            RawConnection {
                stream: Box::new(stream),
                noise,
                local_attempt_id: None,
                source: CandidateSource::LiveOffer,
                carrier: CarrierKind::RelayWs,
                remote_endpoint: RemoteEndpoint::Unknown,
            },
            peer_task,
        )
    }
    #[cfg(test)]
    #[tokio::test]
    async fn shutdown_interrupts_inflight_relay_redemption() {
        for backoff in [false, true] {
            let RelayManagerFixture {
                root,
                shared,
                mut manager,
                peer_key,
                accepted_tx: _accepted_tx,
                control_tx,
            } = dormant_relay_test_manager("shutdown-relay-redemption");
            let (entered_tx, entered_rx) = oneshot::channel();
            let (result_tx, result_rx) = oneshot::channel();
            manager.set_relay_grant_attempt(entered_tx, result_rx);
            let mut task = tokio::spawn(async move {
                if backoff {
                    assert!(manager.sleep_after_failed_dial().await.connected().is_none());
                } else {
                    assert!(matches!(
                        manager.next_connection(&CandidateSet::default()).await,
                        DialAttempt::Shutdown
                    ));
                }
            });
            control_tx
                .send(PeerControl::RelayGrant(Box::new(dormant_relay_ticket(
                    peer_key.public(),
                ))))
                .await
                .unwrap();
            timeout(Duration::from_secs(30), entered_rx)
                .await
                .unwrap()
                .unwrap();
            shared.shutdown.cancel();
            let completed = timeout(Duration::from_secs(30), &mut task).await;
            if completed.is_err() {
                task.abort();
            }
            assert!(
                completed.is_ok(),
                "shutdown must interrupt relay redemption (backoff={backoff})"
            );
            completed.expect("shutdown did not interrupt relay redemption").unwrap();
            assert!(
                result_tx.send(None).is_err(),
                "cancelled relay future must be dropped"
            );
            std::fs::remove_dir_all(root).ok();
        }
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inbound_during_dial_control_relay_wait_is_served() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx,
            control_tx,
        } = dormant_relay_test_manager("dial-control-relay-preemption");
        let peer_public = peer_key.public();
        let (inbound, peer_task) = relay_target_raw_connection(&manager, peer_key).await;
        let RawConnection { stream, noise, .. } = inbound;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        let dial = tokio::spawn(async move {
            let attempt = manager.next_connection(&CandidateSet::default()).await;
            (manager, attempt)
        });
        assert!(control_tx
            .send(PeerControl::RelayGrant(Box::new(dormant_relay_ticket(
                peer_public,
            ))))
            .await
            .is_ok());
        timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("dial-control relay attempt did not start")
            .unwrap();

        assert!(accepted_tx
            .send((stream, noise, RemoteEndpoint::Unknown))
            .await
            .is_ok());
        let (mut manager, attempt) = timeout(Duration::from_secs(30), dial)
            .await
            .expect("inbound connection waited for dial-control relay redemption")
            .unwrap();
        let DialAttempt::Connected(raw) = attempt else {
            panic!("inbound connection did not win dial-control relay redemption");
        };
        assert_eq!(raw.carrier, CarrierKind::Tcp);
        assert_eq!(raw.source, CandidateSource::StaticProfile);
        assert!(
            !result_tx.is_closed(),
            "accepted transport must not cancel a competing relay leg"
        );
        manager.cancel_pending_connections().await;
        assert!(
            result_tx.send(None).is_err(),
            "explicit cancellation must drop relay redemption"
        );

        peer_task.abort();
        drop(raw);
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
