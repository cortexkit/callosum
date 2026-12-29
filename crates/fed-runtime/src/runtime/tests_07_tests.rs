
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inbound_during_failed_dial_relay_wait_is_served() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx,
            control_tx,
        } = dormant_relay_test_manager("failed-dial-relay-preemption");
        let peer_public = peer_key.public();
        let (inbound, peer_task) = relay_target_raw_connection(&manager, peer_key).await;
        let RawConnection { stream, noise, .. } = inbound;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        let backoff = tokio::spawn(async move {
            let raw = manager.sleep_after_failed_dial().await.connected();
            (manager, raw)
        });
        assert!(control_tx
            .send(PeerControl::RelayGrant(Box::new(dormant_relay_ticket(
                peer_public,
            ))))
            .await
            .is_ok());
        timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("failed-dial relay attempt did not start")
            .unwrap();

        assert!(accepted_tx
            .send(RawConnection::accepted_tcp(
                stream,
                noise,
                RemoteEndpoint::Unknown,
                TEST_HUB_ATTEMPT
            ))
            .await
            .is_ok());
        let (mut manager, raw) = timeout(Duration::from_secs(30), backoff)
            .await
            .expect("inbound connection waited for failed-dial relay redemption")
            .unwrap();
        let raw = raw.expect("inbound connection did not win failed-dial relay redemption");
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
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_redemption_without_inbound_still_completes_normally() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx: _accepted_tx,
            control_tx,
        } = dormant_relay_test_manager("relay-redemption-positive-control");
        let peer_public = peer_key.public();
        let (relay, peer_task) = relay_target_raw_connection(&manager, peer_key).await;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        assert!(result_tx.send(Some(relay)).is_ok());
        let dial =
            tokio::spawn(async move { manager.next_connection(&CandidateSet::default()).await });
        assert!(control_tx
            .send(PeerControl::RelayGrant(Box::new(dormant_relay_ticket(
                peer_public,
            ))))
            .await
            .is_ok());

        timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("relay redemption did not start")
            .unwrap();
        let attempt = timeout(Duration::from_secs(30), dial)
            .await
            .expect("relay redemption did not complete without inbound competition")
            .unwrap();
        let DialAttempt::Connected(raw) = attempt else {
            panic!("completed relay redemption did not produce a connection");
        };
        assert_eq!(raw.carrier, CarrierKind::RelayWs);
        assert_eq!(raw.source, CandidateSource::LiveOffer);

        peer_task.abort();
        drop(raw);
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_relay_grant_cannot_overrun_the_grace_deadline() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx: _accepted_tx,
            control_tx: _control_tx,
        } = dormant_relay_test_manager("dormant-relay-deadline");
        let deadline = Instant::now() + Duration::from_millis(150);
        let dormant = dormant_relay_state(&manager, deadline);
        let retained_link = Arc::clone(&manager.link);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        let ticket = dormant_relay_ticket(peer_key.public());
        let transition = tokio::spawn(async move {
            let transition = manager
                .apply_control_to_dormant(PeerControl::RelayGrant(Box::new(ticket)), dormant)
                .await;
            let DormantTransition::Remain(dormant) = transition else {
                panic!("grant submission must retain the dormant deadline");
            };
            manager.wait_dormant_without_candidates(dormant).await
        });

        timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("dormant relay attempt did not start")
            .unwrap();
        let transition = timeout(Duration::from_secs(30), transition)
            .await
            .expect("unredeemed relay grant overran the dormant deadline")
            .unwrap();
        assert!(matches!(transition, DormantTransition::Cleared));
        assert!(
            result_tx.send(None).is_err(),
            "relay attempt was not cancelled"
        );
        assert!(peer_link_is(&retained_link, "down"));
        assert_eq!(
            shared.health.snapshot()["peers"]["tombstone-test-peer"]["tunnel"],
            "closed:dormant_grace_elapsed"
        );

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn expired_dormant_relay_grant_partitions_before_dialing() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx: _accepted_tx,
            control_tx: _control_tx,
        } = dormant_relay_test_manager("expired-dormant-relay-grant");
        let deadline = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let dormant = dormant_relay_state(&manager, deadline);
        let (entered_tx, mut entered_rx) = oneshot::channel();
        let (_result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);

        let transition = timeout(
            Duration::from_secs(30),
            manager.apply_control_to_dormant(
                PeerControl::RelayGrant(Box::new(dormant_relay_ticket(peer_key.public()))),
                dormant,
            ),
        )
        .await
        .expect("expired dormant relay grant did not partition promptly");
        assert!(matches!(transition, DormantTransition::Cleared));
        assert!(
            entered_rx.try_recv().is_err(),
            "expired grant started a dial"
        );
        assert!(peer_link_is(&manager.link, "down"));

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn failed_dormant_relay_grant_within_grace_restores_dormant() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx: _accepted_tx,
            control_tx: _control_tx,
        } = dormant_relay_test_manager("failed-dormant-relay-grant");
        let deadline = Instant::now() + Duration::from_secs(1);
        let dormant = dormant_relay_state(&manager, deadline);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        assert!(result_tx.send(None).is_ok());

        let transition = manager
            .apply_control_to_dormant(
                PeerControl::RelayGrant(Box::new(dormant_relay_ticket(peer_key.public()))),
                dormant,
            )
            .await;
        entered_rx.await.unwrap();
        let DormantTransition::Remain(restored) = transition else {
            panic!("in-grace relay failure did not restore dormant state");
        };
        let transition = manager.wait_dormant_without_candidates(restored).await;
        let DormantTransition::Remain(restored) = transition else {
            panic!("completed relay failure did not retain dormant state");
        };
        assert_eq!(restored.deadline, deadline);
        assert!(peer_link_is(&manager.link, "dormant"));

        manager.partition_dormant("test cleanup").await;
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_relay_grant_within_grace_still_promotes() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx: _accepted_tx,
            control_tx: _control_tx,
        } = dormant_relay_test_manager("successful-dormant-relay-grant");
        let peer_public = peer_key.public();
        let (raw, peer_task) = relay_target_raw_connection(&manager, peer_key).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        let dormant = dormant_relay_state(&manager, deadline);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager.set_relay_grant_attempt(entered_tx, result_rx);
        assert!(result_tx.send(Some(raw)).is_ok());

        let transition = timeout(Duration::from_secs(30), async {
            let transition = manager
                .apply_control_to_dormant(
                    PeerControl::RelayGrant(Box::new(dormant_relay_ticket(peer_public))),
                    dormant,
                )
                .await;
            let DormantTransition::Remain(dormant) = transition else {
                panic!("grant submission must retain dormant state");
            };
            let mut dormant = dormant;
            loop {
                match manager.wait_dormant_without_candidates(dormant).await {
                    DormantTransition::Remain(next) => dormant = next,
                    other => break other,
                }
            }
        })
        .await
        .expect("in-grace dormant relay reconnect did not finish");
        entered_rx.await.unwrap();
        let DormantTransition::Promoted(active) = transition else {
            panic!("in-grace dormant relay reconnect did not promote");
        };
        assert!(peer_link_is(&manager.link, "active"));
        assert_eq!(manager.link.session.install_count(), 1);

        active.task.abort();
        let _ = active.task.await;
        manager.link.teardown_reachable_close().await;
        peer_task.abort();
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    // A call that parks on a dormant peer notifies demand, and parked calls
    // re-notify on every link-state wake. Over a slow path a dial can take
    // seconds, so if demand abandoned the dial in flight and started over, a
    // steady stream of calls would keep the reconnect from ever finishing and
    // every parked call would run out its deadline.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn dormant_demand_does_not_restart_an_in_flight_dial() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx: _accepted_tx,
            control_tx: _control_tx,
        } = dormant_relay_test_manager("dormant-demand-in-flight-dial");
        // A static address makes the dormant turn take its dial path; the
        // faked dial below never touches it.
        manager.runtime.peer = Arc::new(Peer {
            address: Some("127.0.0.1:1".to_string()),
            ..(*manager.runtime.peer).clone()
        });
        let peer_public = peer_key.public();
        let local_key = Arc::clone(&manager.runtime.shared.keypair);
        let local_public = local_key.public();
        // In-memory transport with the manager as initiator, like a real
        // outbound direct dial, so no step waits on the kernel while the paused
        // clock is free to jump.
        let (mut local_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
        let pinned_local = [local_public];
        let (local_noise, peer_noise) = tokio::join!(
            initiate(&mut local_stream, std::sync::Arc::new(local_key.clone()), peer_public),
            respond(&mut peer_stream, std::sync::Arc::new(peer_key.clone()), &pinned_local),
        );
        let mut peer_noise = peer_noise.unwrap();
        let peer_params = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let peer_task = tokio::spawn(async move {
            let negotiated = exchange_hello(&mut peer_stream, &mut peer_noise, &peer_params)
                .await
                .unwrap();
            let session =
                close_task_from_driver(Box::new(peer_stream), peer_noise, negotiated, peer_params);
            let _ = session.await;
        });
        let raw = RawConnection {
            hub_attempt: TEST_HUB_ATTEMPT,
            stream: Box::new(local_stream),
            noise: local_noise.unwrap(),
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        };

        let deadline = Instant::now() + Duration::from_secs(60);
        let dormant = dormant_relay_state(&manager, deadline);
        let link = Arc::clone(&manager.link);
        let (attempts_tx, mut attempts_rx) = mpsc::unbounded_channel();
        manager.set_dormant_dial_attempts(attempts_tx);
        // Drive dormant turns the way the peer loop does: a Remain goes
        // straight back into another turn.
        let turns = tokio::spawn(async move {
            let mut dormant = dormant;
            loop {
                match manager.run_dormant_turn(dormant).await {
                    DormantTransition::Remain(next) => dormant = next,
                    other => return (manager, other),
                }
            }
        });

        let first_dial = attempts_rx
            .recv()
            .await
            .expect("dormant turn never started a dial");
        link.session.notify_demand();
        // Well inside both the grace deadline and the direct-dial budget; the
        // dormant task runs to its next await before the paused clock moves.
        sleep(Duration::from_millis(100)).await;
        assert!(
            !first_dial.is_closed(),
            "demand dropped the dial that was already in flight"
        );
        assert!(
            attempts_rx.try_recv().is_err(),
            "demand started a second dial while one was in flight"
        );

        // Hello now runs concurrently with the grace timer. Use real time for
        // blocking store reads so the paused clock cannot skip to grace expiry
        // merely because the async executor is temporarily idle.
        tokio::time::resume();
        assert!(first_dial.send(Some(raw)).is_ok());
        let (manager, transition) = turns.await.unwrap();
        let DormantTransition::Promoted(active) = transition else {
            panic!("the held dial did not promote the dormant peer once it completed");
        };
        assert!(peer_link_is(&manager.link, "active"));
        assert_eq!(manager.link.session.install_count(), 1);
        assert!(
            attempts_rx.try_recv().is_err(),
            "a second dial began before the first completed"
        );

        active.task.abort();
        let _ = active.task.await;
        manager.link.teardown_reachable_close().await;
        peer_task.abort();
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_deadline_cancels_a_blocked_hello_and_partitions_promptly() {
        let root = temp_dir("dormant-hello-deadline");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let peer_key = DeviceKeypair::generate().unwrap();
        let local_public = local_key.public();
        let peer_public = peer_key.public();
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
                  "session": "dormant-hello"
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
        let health = Arc::new(HealthState::default());
        let shutdown = CancellationToken::new();
        let shared = Arc::new(Shared {
            settings: None,
            remote_pairing: Default::default(),
            secrets: Default::default(),
            health: Arc::clone(&health),
            shutdown: shutdown.clone(),
            ..Shared::for_test(Arc::clone(&local_key), profile, Arc::clone(&store), &root)
        });
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let mut manager = ConnectionManager::new(PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission: {
                let authority = PeerAdmission::new_for_peer(
                    peer_public, Arc::clone(&health), "peer".to_string(), DEFAULT_MAX_BODY_BYTES,
                );
                authority.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
                authority
            },
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        });

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let noise = respond(&mut stream, std::sync::Arc::new(peer_key.clone()), &[local_public])
                .await
                .unwrap();
            (stream, noise)
        };
        let dial = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let noise = initiate(&mut stream, std::sync::Arc::new(local_key.clone()), peer_public)
                .await
                .unwrap();
            (stream, noise)
        };
        let ((stream, noise), peer_side) = tokio::join!(dial, accept);
        let peer_hold = tokio::spawn(async move {
            let _peer_side = peer_side;
            std::future::pending::<()>().await;
        });
        let deadline = Instant::now() + Duration::from_millis(100);
        let dormant = DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: NegotiatedSession {
                peer_max_subscriptions: Some(16),
                version: 4,
                peer_max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                peer_max_in_flight: DEFAULT_MAX_IN_FLIGHT,
                peer_keepalive_interval_ms: 1_000,
                peer_incarnation: INC_B.to_string(),
                peer_ledger_epoch: "peer-ledger-epoch".to_string(),
                peer_features: vec![FEATURE_EFFECTS_V1.to_string()],
                peer_offered_features: vec![FEATURE_EFFECTS_V1.to_string()],
                peer_connection_attempt_id: None,
                peer_announcement: HelloAnnouncement::default(),
                peer_session_kind: Default::default(),
                peer_bridge_id: None,
                quantum_safe: false,
                peer_app_version: None,
            },
            demand_gate: manager.link.enter_dormant(deadline, 1),
        };
        let raw = RawConnection {
            hub_attempt: TEST_HUB_ATTEMPT,
            stream: Box::new(stream),
            noise,
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        };
        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        manager.set_before_hello_wait(entered_tx, release_rx);
        let transition = tokio::spawn(async move {
            let mut transition = manager.start_dormant_preparation(dormant, raw).await;
            loop {
                match transition {
                    DormantTransition::Remain(dormant) => {
                        transition = manager.run_dormant_turn(dormant).await;
                    }
                    other => break other,
                }
            }
        });
        entered_rx.await.unwrap();
        let transition = tokio::time::timeout(
            Duration::from_secs(30),
            transition,
        )
        .await
        .expect("blocked HELLO continuation did not stop at the grace deadline")
        .unwrap();
        assert!(matches!(transition, DormantTransition::Cleared));
        assert_eq!(
            health.snapshot()["peers"]["peer"]["tunnel"],
            "closed:dormant_grace_elapsed"
        );

        peer_hold.abort();
        shutdown.cancel();
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_deadline_covers_recovery_and_prevents_late_install() {
        let root = temp_dir("dormant-recovery-deadline");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let peer_key = DeviceKeypair::generate().unwrap();
        let local_public = local_key.public();
        let peer_public = peer_key.public();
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
                  "session": "dormant-deadline"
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

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer_hello = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let local_hello = params(
            "local",
            "1777d7c4-4245-476a-b5b0-658f375c8df6",
            &[FEATURE_EFFECTS_V1],
            1_000,
        );
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut noise = respond(&mut stream, std::sync::Arc::new(peer_key.clone()), &[local_public])
                .await
                .unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &peer_hello)
                .await
                .unwrap();
            (tokio::spawn(close_task_from_driver(
                Box::new(stream),
                noise,
                negotiated,
                peer_hello,
            )),)
        };
        let dial = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut noise = initiate(&mut stream, std::sync::Arc::new(local_key.clone()), peer_public)
                .await
                .unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &local_hello)
                .await
                .unwrap();
            (stream, noise, negotiated)
        };
        let ((stream, noise, negotiated), (peer_task,)) = tokio::join!(dial, accept);

        let health = Arc::new(HealthState::default());
        let shutdown = CancellationToken::new();
        let shared = Arc::new(Shared {
            settings: None,
            remote_pairing: Default::default(),
            secrets: Default::default(),
            health: Arc::clone(&health),
            shutdown: shutdown.clone(),
            ..Shared::for_test(local_key, profile, Arc::clone(&store), &root)
        });
        let (accepted_tx, accepted_rx) = mpsc::channel(1);
        let (control_tx, control_rx) = mpsc::channel(1);
        let admission = PeerAdmission::new_for_peer(
            peer_public,
            Arc::clone(&health),
            peer.name.clone(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
        let runtime = PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        };
        let mut manager = ConnectionManager::new(runtime);
        let deadline = Instant::now() + Duration::from_millis(100);
        let demand_gate = manager.link.enter_dormant(deadline, 1);
        let dormant = DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: negotiated.clone(),
            demand_gate,
        };
        let prepared = PreparedSession {
            hub_pairing: None,
            limits: None,
            settled_hello_log: None,
            remote_pairing_generation: None,
            stream: Box::new(stream),
            noise,
            negotiated,
            ours: local_hello,
            candidate: SessionCandidate {
                connection_attempt_id_hex: None,
                initiator_pubkey: local_public,
            },
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            own_record_hello: OwnRecordHello::default(),
        };

        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        manager.set_before_recovery_wait(entered_tx, release_rx);
        let retained_link = Arc::clone(&manager.link);
        let promotion =
            tokio::spawn(async move { manager.promote_dormant(dormant, prepared).await });
        entered_rx.await.unwrap();

        let transition = tokio::time::timeout(
            Duration::from_secs(30),
            promotion,
        )
        .await
        .expect("dormant recovery did not stop at the grace deadline")
        .unwrap();
        assert!(matches!(transition, DormantTransition::Cleared));
        assert!(retained_link.session.current().is_none());
        assert_eq!(
            retained_link.session.install_count(),
            0,
            "an expired dormant continuation must never reach final session install"
        );
        let snapshot = health.snapshot();
        assert_eq!(
            snapshot["peers"]["peer"]["tunnel"],
            "closed:dormant_grace_elapsed"
        );

        drop(accepted_tx);
        drop(control_tx);
        shutdown.cancel();
        peer_task.abort();
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// A relay close that makes a computer dormant can be observed after a
    /// ready successor, when `admit_prepared` retires the closed incumbent
    /// itself. The successor must then be promoted under the same grace
    /// deadline as when the close is seen first: recovery that runs past the
    /// deadline leaves the peer partitioned and never installs the session.
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn successor_seen_before_a_dormant_close_keeps_the_grace_deadline() {
        let root = temp_dir("dormant-close-successor-first");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let peer_key = DeviceKeypair::generate().unwrap();
        let local_public = local_key.public();
        let peer_public = peer_key.public();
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
                  "session": "dormant-successor-first"
                }}
              }}]
            }}"#,
            peer_public.to_hex()
        );
        let profile = Profile::parse(&raw_profile, local_public).unwrap();
        let mut peer = Profile::parse(&raw_profile, local_public)
            .unwrap()
            .peers
            .into_iter()
            .next()
            .unwrap();
        peer.reconnect_grace_ms = 100;
        let peer = Arc::new(peer);

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer_hello = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let local_hello = params(
            "local",
            "1777d7c4-4245-476a-b5b0-658f375c8df6",
            &[FEATURE_EFFECTS_V1],
            1_000,
        );
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut noise = respond(&mut stream, std::sync::Arc::new(peer_key.clone()), &[local_public])
                .await
                .unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &peer_hello)
                .await
                .unwrap();
            (tokio::spawn(close_task_from_driver(
                Box::new(stream),
                noise,
                negotiated,
                peer_hello,
            )),)
        };
        let dial = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut noise = initiate(&mut stream, std::sync::Arc::new(local_key.clone()), peer_public)
                .await
                .unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &local_hello)
                .await
                .unwrap();
            (stream, noise, negotiated)
        };
        let ((stream, noise, negotiated), (peer_task,)) = tokio::join!(dial, accept);

        let health = Arc::new(HealthState::default());
        let shutdown = CancellationToken::new();
        let shared = Arc::new(Shared {
            settings: None,
            remote_pairing: Default::default(),
            secrets: Default::default(),
            health: Arc::clone(&health),
            shutdown: shutdown.clone(),
            ..Shared::for_test(local_key, profile, Arc::clone(&store), &root)
        });
        let (accepted_tx, accepted_rx) = mpsc::channel(1);
        let (control_tx, control_rx) = mpsc::channel(1);
        let admission = PeerAdmission::new_for_peer(
            peer_public,
            Arc::clone(&health),
            peer.name.clone(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
        let mut manager = ConnectionManager::new(PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        });
        // Only a reconnect runs recovery synchronously, which is where the
        // test holds the successor.
        manager.has_connected_before = true;

        // The incumbent's relay carrier already closed with 4000, which makes
        // the peer dormant, but the manager has not observed the task's end.
        let (mut incumbent, incumbent_peer) = active_tcp_session(1_000).await;
        incumbent.handle.bye(SHUTDOWN_BYE).await.unwrap();
        let finished = std::mem::replace(
            &mut incumbent.task,
            tokio::spawn(async { CloseReason::TransportClosed { code: Some(4000) } }),
        );
        let _ = finished.await;
        let _ = incumbent_peer.await;
        assert!(incumbent.handle.is_closed());
        incumbent.carrier = CarrierKind::RelayWs;
        incumbent.negotiated = negotiated.clone();

        let prepared = PreparedSession {
            hub_pairing: None,
            limits: None,
            settled_hello_log: None,
            remote_pairing_generation: None,
            stream: Box::new(stream),
            noise,
            negotiated,
            ours: local_hello,
            candidate: SessionCandidate {
                connection_attempt_id_hex: None,
                initiator_pubkey: local_public,
            },
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            own_record_hello: OwnRecordHello::default(),
        };
        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        manager.set_before_recovery_wait(entered_tx, release_rx);
        let retained_link = Arc::clone(&manager.link);
        let admitted = tokio::spawn(async move {
            let mut active = Some(incumbent);
            let mut dormant = None;
            manager
                .admit_prepared(&mut active, &mut dormant, prepared)
                .await;
            (active.is_some(), dormant.is_some())
        });
        tokio::time::timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("successor recovery did not start")
            .unwrap();

        let (active, dormant) = tokio::time::timeout(Duration::from_secs(30), admitted)
            .await
            .expect("a successor seen before the dormant close outlived the grace deadline")
            .unwrap();
        assert!(!active, "no session may be installed past the grace deadline");
        assert!(!dormant, "the elapsed grace must partition the peer");
        assert_eq!(retained_link.session.install_count(), 0);
        assert_eq!(
            health.snapshot()["peers"]["peer"]["tunnel"],
            "closed:dormant_grace_elapsed"
        );

        drop(accepted_tx);
        drop(control_tx);
        shutdown.cancel();
        peer_task.abort();
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// A dormant promotion whose grace deadline passes just after the
    /// successor was installed must close that session the ordinary way: the
    /// peer is told why, and the session's own teardown runs and stops its
    /// driver. Aborting the session task would skip both and leave the driver
    /// running detached from the manager.
    #[cfg(test)]
    #[tokio::test]
    async fn dormant_promotion_past_its_deadline_closes_the_installed_session() {
        let (root, store, mut manager, prepared, mut wire, _health) =
            first_clean_activation_fixture().await;
        let closed = Arc::new(Notify::new());
        manager.activation_session_closed = Some(Arc::clone(&closed));
        let session_closed = closed.notified();
        tokio::pin!(session_closed);
        session_closed.as_mut().enable();
        manager.dormant_deadline_elapses_after_activation = true;
        let deadline = Instant::now() + Duration::from_secs(60);
        let dormant = DormantPeerState {
            since: Instant::now(),
            deadline,
            negotiated: prepared.negotiated.clone(),
            demand_gate: manager.link.enter_dormant(deadline, 1),
        };
        let guard = Duration::from_secs(30);
        let transition = timeout(guard, manager.promote_dormant(dormant, prepared))
            .await
            .expect("dormant promotion did not finish");
        assert!(matches!(transition, DormantTransition::Cleared));
        timeout(guard, session_closed)
            .await
            .expect("the installed session ended without its own teardown");
        loop {
            if let FedHeader::Bye { code, .. } = wire.next_frame(guard).await.header {
                assert_eq!(code, "fed_recovery_incomplete");
                break;
            }
        }
        manager.runtime.shared.shutdown.cancel();
        drop((manager, wire, store));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn dormant_send_registers_waiter_before_observing_the_link_state() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let link = PeerLinkHandle::new();
        link.enter_dormant(Instant::now() + Duration::from_secs(60), 1);
        link.set_after_snapshot_hook({
            let link = link.clone();
            let handle = harness.handle.clone();
            move || link.install(handle)
        });

        link.send_with_deadline(outbound_catalog(302), Duration::from_secs(30))
            .await
            .expect("install notification between state-check and await must not be lost");
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(matches!(
            frame.header,
            FedHeader::Catalog { generation: 302 }
        ));
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn draining_link_retains_handle_and_reuses_one_gate_for_origin_calls() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let link = PeerLinkHandle::new();
        link.install_with_generation(harness.handle.clone(), 7);
        link.enter_draining(1);
        assert!(link.current().is_some());
        link.send(outbound_catalog(401)).await.unwrap();
        assert!(matches!(
            harness
                .next_peer_frame(Duration::from_secs(30))
                .await
                .header,
            FedHeader::Catalog { generation: 401 }
        ));

        let call = || OutboundFrame {
            header_json: call_header(INC_B, 1, "fed-test", None, Some(false), None, 500),
            body: Vec::new(),
        };
        let stamp = Arc::new(std::sync::OnceLock::new());
        let parked = tokio::spawn({
            let link = link.clone();
            let stamp = Arc::clone(&stamp);
            async move {
                link.send_stamped(call(), None, Duration::from_secs(30), Some(&stamp))
                    .await
            }
        });
        let gate = match &*link.state.lock().unwrap() {
            PeerLinkState::Draining { gate, .. } => Arc::clone(gate),
            _ => panic!("link must be draining"),
        };
        wait_for_parked(&gate, 1).await;
        assert_eq!(stamp.get(), None, "parked call must remain unstamped");
        assert_eq!(
            link.send_stamped(call(), None, Duration::from_millis(10), None)
                .await,
            Err(PeerLinkSendError::Busy)
        );
        let dormant = link.enter_dormant(Instant::now() + Duration::from_secs(60), 1);
        assert!(Arc::ptr_eq(&gate, &dormant));
        link.install_with_generation(harness.handle.clone(), 8);
        parked.await.unwrap().unwrap();
        assert_eq!(stamp.get(), Some(&8));
        assert!(matches!(
            harness
                .next_peer_call_frame(Duration::from_secs(30))
                .await
                .header,
            FedHeader::Call { .. }
        ));
        harness.cleanup();
    }
    /// A read may wait for a connection as long as its limit, and has the whole
    /// limit again for the answer once a session takes it.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn a_read_that_waited_for_a_connection_has_its_full_time_for_the_answer() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = harness.handler(true, 1_000);
        let gate = handler
            .session
            .enter_dormant(Instant::now() + Duration::from_secs(30), 1);
        let caller = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("pure"))
                .await
        });
        wait_for_parked(&gate, 1).await;
        tokio::time::advance(Duration::from_millis(900)).await;
        harness.link_handle.install(harness.handle.clone());
        let frame = harness.next_peer_non_keepalive().await;
        assert!(matches!(
            frame.header,
            FedHeader::Call {
                deadline_ms: 1_000,
                ..
            }
        ));
        // The limit and the 5 s of grace would be over by now if they counted
        // from the start of the wait.
        tokio::time::advance(Duration::from_millis(5_300)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !caller.is_finished(),
            "the wait for a connection must not shorten the time for the answer"
        );
        tokio::time::advance(Duration::from_millis(1_000)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(caller.is_finished(), "a read without an answer must end");
        assert!(
            matches!(caller.await.unwrap(), subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_deadline")
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn rotation_receiver_window_pure_call_stays_unstamped_until_successor() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut successor = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_, _events, _, link) = first.peer_session(None, None);
        link.session
            .install_with_generation(first.handle.clone(), 7);
        let mut handler = first.handler(true, 1_000);
        let owned = Arc::get_mut(&mut handler).unwrap();
        owned.session = link.session.clone();
        owned.outbound = Arc::clone(&link.outbound);

        first.handle.bye(FED_REKEY_BYE).await.unwrap();
        while !first.handle.is_closed() {
            tokio::task::yield_now().await;
        }
        let (snapshot_tx, snapshot_rx) = oneshot::channel();
        link.session.set_after_snapshot_hook(move || {
            let _ = snapshot_tx.send(());
        });
        let caller = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("pure"))
                .await
        });
        snapshot_rx.await.unwrap();
        let (effect, stamp) = loop {
            if let Some((effect, entry)) = link.outbound.lock().await.iter().next() {
                break (effect.clone(), Arc::clone(&entry.written_on));
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(
            stamp.get(),
            None,
            "a closed handle cannot acquire its generation"
        );
        link.admission.set_rotating(&link.session, 1);
        link.complete_rotation().await;
        assert!(
            link.outbound.lock().await.contains_key(&effect),
            "parked call belongs to the successor"
        );
        link.session
            .install_with_generation(successor.handle.clone(), 8);
        let frame = successor.next_peer_non_keepalive().await;
        assert!(
            matches!(frame.header, FedHeader::Call { on_behalf_of: None, effect: ref seen, .. } if *seen == effect)
        );
        assert_eq!(stamp.get(), Some(&8));
        let entry = link.outbound.lock().await.remove(&effect).unwrap();
        assert!(entry
            .reply
            .send(OutboundReply::Terminal(OutboundTerminal {
                binary: false,
                kind: CallFrameKind::Response,
                body: b"successor".to_vec(),
                body_omitted: false,
            }))
            .is_ok());
        assert_eq!(
            caller.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"successor".to_vec())
        );
        first.cleanup();
        successor.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn rotation_mutation_waits_for_notifying_bind_and_deadline_has_no_intent() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut successor = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = first.spawn_origin_pump();
        let earlier = tokio::spawn({
            let handler = first.handler(true, 10_000);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let (earlier_effect, _, _) = loop {
            let frame = first.next_peer_non_keepalive().await;
            if matches!(frame.header, FedHeader::Call { .. }) {
                break take_call(frame);
            }
        };
        first
            .send_terminal(&earlier_effect, "response", b"settled".to_vec())
            .await;
        assert_eq!(
            earlier.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"settled".to_vec())
        );
        assert_eq!(
            first
                .store
                .send_log_get(&earlier_effect)
                .unwrap()
                .unwrap()
                .state,
            "recorded"
        );

        first.admission.set_rotating(&first.link_handle, 2);
        let bound = tokio::spawn({
            let handler = first.handler(true, 10_000);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let capacity = { Arc::clone(&first.admission.state.lock().unwrap().demand_capacity) };
        while capacity.available_permits() == first.negotiated.peer_max_in_flight as usize {
            tokio::task::yield_now().await;
        }
        assert!(first
            .store
            .send_log_unsettled_for_peer(&first.peer_fp)
            .unwrap()
            .is_empty());
        let short = tokio::spawn({
            let handler = first.handler(true, 250);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(250)).await;
        assert!(
            matches!(short.await.unwrap(), subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_busy")
        );
        assert!(
            first
                .store
                .send_log_unsettled_for_peer(&first.peer_fp)
                .unwrap()
                .is_empty(),
            "expired park cannot mint an intent"
        );

        let (generation, _, _) = first
            .admission
            .bind_session(successor.handle.clone(), &successor.negotiated, false)
            .unwrap();
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(first.admission.final_install(
            generation,
            &first.link_handle,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize
        ));
        let (effect, _, _) = loop {
            let frame = successor.next_peer_non_keepalive().await;
            if matches!(frame.header, FedHeader::Call { .. }) {
                break take_call(frame);
            }
        };
        assert!(effect.seq > earlier_effect.seq);
        assert_eq!(
            first.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert!(!first.link_handle.is_draining());
        bound.abort();
        first.cleanup();
        successor.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn rotation_bind_clears_before_final_install_notifies_waiter() {
        let first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut successor = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        first.admission.set_rotating(&first.link_handle, 1);
        let caller = tokio::spawn({
            let handler = first.handler(true, 10_000);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("mutate"))
                    .await
            }
        });
        let capacity = Arc::clone(&first.admission.state.lock().unwrap().demand_capacity);
        while capacity.available_permits() == first.negotiated.peer_max_in_flight as usize {
            tokio::task::yield_now().await;
        }
        let (generation, _, _) = first
            .admission
            .bind_session(successor.handle.clone(), &successor.negotiated, false)
            .unwrap();
        assert!(
            !first.admission.state.lock().unwrap().rotating,
            "bind must clear rotation before its wakeup"
        );
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(first.admission.final_install(
            generation,
            &first.link_handle,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize
        ));
        let frame = successor.next_peer_non_keepalive().await;
        assert!(
            matches!(frame.header, FedHeader::Call { .. }),
            "notifying install must release parked mutation"
        );
        caller.abort();
        first.cleanup();
        successor.cleanup();
    }
    /// After the peer sends `bye {code:"fed_rekey_needed"}`, the dialer marks
    /// the rotation and enters the dormant slot, which fences the retiring
    /// session before the successor is dialled. The re-export provider is
    /// retained across that gap, so a mutating call reaching the provider in
    /// it must park and be written on the successor instead of being refused.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn peer_rekey_window_provider_call_parks_and_mints_on_successor() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut successor = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_, _events, _, link) = first.peer_session(None, None);
        let mut handler = first.provider_handler(10_000);
        let owned = Arc::get_mut(&mut handler).unwrap();
        owned.session = link.session.clone();
        owned.outbound = Arc::clone(&link.outbound);

        // The same steps, in the same order, as the manager's handling of a
        // rotation close: the retiring handle is closed, `after_session_close`
        // marks the rotation and retires its unwritten work, then
        // `enter_dormant` closes the admission gate and fences the session.
        first.handle.bye(FED_REKEY_NEEDED_BYE).await.unwrap();
        while !first.handle.is_closed() {
            tokio::task::yield_now().await;
        }
        link.admission.set_rotating(&link.session, 1);
        link.complete_rotation().await;
        link.enter_dormant(Instant::now() + Duration::from_secs(60), 1);
        assert!(
            first
                .admission
                .state
                .lock()
                .unwrap()
                .session
                .as_ref()
                .is_some_and(|session| session.fence.is_cancelled()),
            "the window under test has a fenced retiring session"
        );

        let capacity = Arc::clone(&first.admission.state.lock().unwrap().demand_capacity);
        let caller = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_provider_request(
                        CancellationToken::new(),
                        CallSurfaceKind::Tool,
                        call_body("mutate"),
                    )
                    .await
            }
        });
        // A parked mutation holds one demand permit while it waits for a
        // session it can mint on.
        while capacity.available_permits() == first.negotiated.peer_max_in_flight as usize {
            if caller.is_finished() {
                panic!(
                    "rotation-window call was answered instead of parking: {:?}",
                    caller.await.unwrap()
                );
            }
            tokio::task::yield_now().await;
        }
        assert!(
            first
                .store
                .send_log_unsettled_for_peer(&first.peer_fp)
                .unwrap()
                .is_empty(),
            "a parked call has not minted an intent"
        );

        let (generation, _, _) = first
            .admission
            .bind_session(successor.handle.clone(), &successor.negotiated, false)
            .unwrap();
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(first.admission.final_install(
            generation,
            &link.session,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize
        ));
        let (effect, _, _) = loop {
            let frame = successor.next_peer_non_keepalive().await;
            if matches!(frame.header, FedHeader::Call { .. }) {
                break take_call(frame);
            }
        };
        assert_eq!(
            first.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        assert_eq!(
            first
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            1,
            "the re-export provider is retained across the rotation"
        );
        let entry = link.outbound.lock().await.remove(&effect).unwrap();
        assert!(entry
            .reply
            .send(OutboundReply::Terminal(OutboundTerminal {
                binary: false,
                kind: CallFrameKind::Response,
                body: b"successor".to_vec(),
                body_omitted: false,
            }))
            .is_ok());
        assert_eq!(
            caller.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"successor".to_vec())
        );
        first.cleanup();
        successor.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn rotation_refusal_holds_quiescence_until_busy_is_on_wire() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, link) = harness.peer_session(None, None);
        let name = fed_core::pairing::display_safe(&session.peer().name);
        let peer_fp = harness.peer_fp.clone();
        let mark = crate::rdv_control::install_test_logger();
        link.enable_fake_provider_spawn();
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *session.rotation_refusal_wait.lock().unwrap() = Some(TestStageWait {
            entered: entered_tx,
            release: release_rx,
        });
        let task = harness.spawn_production_session(session, events);
        harness.admission.set_rotating(&link.session, 2);
        harness
            .send_catalog(1, provider_catalog_body(Vec::new()))
            .await;
        let status = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 998,
        };
        send_peer_effect_status(&mut harness, &status).await;
        loop {
            let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
            if matches!(frame.header, FedHeader::EffectStatusResult { effect, .. } if effect == status)
            {
                break;
            }
        }
        assert!(
            !task.is_finished(),
            "catalog and status must leave the session serving"
        );
        let refused = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 999,
        };
        harness.send_mutating_call(&refused).await;
        entered_rx.await.unwrap();
        let admission = Arc::clone(&harness.admission);
        let handle = harness.handle.clone();
        let drain = tokio::spawn(async move {
            admission
                .wait_for_drain(tokio::time::Instant::now() + Duration::from_secs(7_200))
                .await;
            handle.bye(FED_REKEY_BYE).await.unwrap();
        });
        harness.admission.drain_wait_entered.notified().await;
        tokio::task::yield_now().await;
        assert!(
            !drain.is_finished(),
            "quiescence cannot pass an unsent refusal"
        );
        assert!(matches!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &refused)
                .unwrap(),
            LedgerAnswer::NotFound { .. }
        ));
        release_tx.send(()).unwrap();
        let busy = harness.next_peer_non_keepalive().await;
        assert!(
            matches!(busy.header, FedHeader::CallFrame { effect, kind: CallFrameKind::Error, .. } if effect == refused)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&busy.body).unwrap()["code"],
            "fed_busy"
        );
        let lines: Vec<_> = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|line| {
                line.target == "runtime"
                    && line.message.contains(&peer_fp)
                    && line.message.starts_with("refused a call from a peer ")
            })
            .map(|line| {
                assert_eq!(line.level, tracing::Level::INFO);
                line.message
            })
            .collect();
        assert_eq!(
            lines,
            [format!("refused a call from a peer peer_id={peer_fp} name={name} module_name=remote operation=mutate code=fed_busy")]
        );
        assert!(crate::store::audit_cli_rows(&harness.root.join("store.db"))
            .unwrap()
            .iter()
            .all(|row| row.incarnation != refused.incarnation || row.seq != refused.seq));
        let bye = harness.next_peer_non_keepalive().await;
        assert!(matches!(bye.header, FedHeader::Bye { code, .. } if code == FED_REKEY_BYE));
        assert!(matches!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &refused)
                .unwrap(),
            LedgerAnswer::NotFound { .. }
        ));
        drain.await.unwrap();
        task.await.unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn rotation_close_class_and_completion_preserve_terminal_and_unwritten_work() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.session
            .install_with_generation(harness.handle.clone(), 7);
        let mut handler = harness.handler(true, 10_000);
        let owned = Arc::get_mut(&mut handler).unwrap();
        owned.session = link.session.clone();
        owned.outbound = Arc::clone(&link.outbound);
        let caller = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("pure"))
                .await
        });
        let (terminal_effect, _, _) = take_call(harness.next_peer_non_keepalive().await);
        let terminal = link.outbound.lock().await.remove(&terminal_effect).unwrap();
        assert!(terminal
            .reply
            .send(OutboundReply::Terminal(OutboundTerminal {
                binary: false,
                kind: CallFrameKind::Response,
                body: b"real terminal".to_vec(),
                body_omitted: false,
            }))
            .is_ok());
        assert_eq!(
            caller.await.unwrap(),
            subc_client_rs::HandlerOutcome::Response(b"real terminal".to_vec())
        );
        for code in [FED_REKEY_BYE, FED_REKEY_NEEDED_BYE] {
            for carrier in [CarrierKind::Tcp, CarrierKind::RelayWs] {
                for reason in [
                    CloseReason::LocalBye {
                        code: code.to_string(),
                    },
                    CloseReason::PeerBye {
                        code: code.to_string(),
                    },
                ] {
                    assert_eq!(
                        classify_close(&reason, carrier),
                        SessionCloseClass::Rotation
                    );
                }
            }
        }
        let mut replies = Vec::new();
        for (seq, mutating, generation) in
            [(1, false, Some(7)), (2, false, None), (3, true, Some(7))]
        {
            let effect = EffectRef {
                incarnation: INC_B.to_string(),
                seq,
            };
            let (tx, rx) = oneshot::channel();
            let stamp = Arc::new(std::sync::OnceLock::new());
            if let Some(generation) = generation {
                stamp.set(generation).unwrap();
            }
            link.outbound.lock().await.insert(
                effect.clone(),
                OutboundEffect {
                    peer_fp: harness.peer_fp.clone(),
                    reply: tx,
                    mutating,
                    written_on: stamp,
                    caller: None,
                },
            );
            replies.push((effect, rx));
        }
        let (status_tx, status_rx) = oneshot::channel();
        link.pending_status
            .lock()
            .await
            .insert(replies[0].0.clone(), status_tx);
        link.admission.set_rotating(&link.session, 4);
        link.complete_rotation().await;
        link.complete_rotation().await;
        assert!(
            matches!(replies[0].1.try_recv(), Ok(OutboundReply::SentCallLost(body)) if body.code == "fed_partition")
        );
        assert!(
            replies[1].1.try_recv().is_err(),
            "unstamped pure call must stay parked"
        );
        assert!(
            replies[2].1.try_recv().is_err(),
            "mutation must remain for reconciliation"
        );
        assert_eq!(link.outbound.lock().await.len(), 2);
        assert!(
            status_rx.await.is_err(),
            "session-bound status query must be cleared"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn dormant_peer_link_parks_demand_and_caps_queue() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let link = PeerLinkHandle::new();
        let gate = link.enter_dormant(Instant::now() + Duration::from_secs(60), 2);

        let first = tokio::spawn({
            let link = link.clone();
            async move {
                link.send_with_deadline(outbound_catalog(101), Duration::from_secs(30))
                    .await
            }
        });
        let second = tokio::spawn({
            let link = link.clone();
            async move {
                link.send_with_deadline(outbound_catalog(102), Duration::from_secs(30))
                    .await
            }
        });
        wait_for_parked(&gate, 2).await;

        let overflow = link
            .send_with_deadline(outbound_catalog(103), Duration::from_secs(2))
            .await;
        assert_eq!(overflow, Err(PeerLinkSendError::Busy));
        assert_eq!(gate.parked_len(), 2, "overflow must not grow the queue");

        link.install(harness.handle.clone());
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        let one = harness.next_peer_frame(Duration::from_secs(30)).await;
        let two = harness.next_peer_frame(Duration::from_secs(30)).await;
        let mut generations = [one, two]
            .into_iter()
            .map(|frame| match frame.header {
                FedHeader::Catalog { generation } => generation,
                other => panic!("expected catalog frame after dormant replay, got {other:?}"),
            })
            .collect::<Vec<_>>();
        generations.sort_unstable();
        assert_eq!(generations, vec![101, 102]);
        harness.cleanup();
    }
    // Dormant tombstone handling relies on clearing the link to fail parked
    // demand and leave no reconnectable handle. This test exercises slot
    // clearing, not the full tombstone path through the connection manager.
    #[cfg(test)]
    #[tokio::test]
    async fn dormant_slot_clear_fails_parked_demand_and_leaves_no_handle() {
        let link = PeerLinkHandle::new();
        let gate = link.enter_dormant(Instant::now() + Duration::from_secs(5), 1);
        let parked = tokio::spawn({
            let link = link.clone();
            async move {
                link.send_with_deadline(outbound_catalog(201), Duration::from_secs(2))
                    .await
            }
        });
        wait_for_parked(&gate, 1).await;
        link.clear();
        assert_eq!(parked.await.unwrap(), Err(PeerLinkSendError::Closed));
        assert!(
            link.current().is_none(),
            "clearing the dormant slot must not retain a reconnectable session"
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn recovery_owner_rejects_same_effect_waiter_from_another_peer() {
        let admission_a = PeerAdmission::new();
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 700,
        };
        {
            let mut guard = admission_a.mint_guard(0);
            guard.set_effect(effect.clone());
        }
        let outbound_b = Arc::new(Mutex::new(HashMap::new()));
        let (reply_tx, mut reply_rx) = oneshot::channel();
        outbound_b.lock().await.insert(
            effect.clone(),
            OutboundEffect {
                peer_fp: "peer-b".to_string(),
                reply: reply_tx,
                mutating: true,
                written_on: Arc::new(std::sync::OnceLock::new()),
                caller: None,
            },
        );
        let owner_a = RecoveryOwner {
            peer_fp: "peer-a".to_string(),
            admission: Arc::clone(&admission_a),
            outbound: Arc::clone(&outbound_b),
            kept_open: Arc::default(),
        };

        // Matching effect IDs cannot cross peer identity when recovery delivers settlement.
        owner_a
            .deliver(&effect, RecoverySettlement::Ambiguous)
            .await;
        assert!(matches!(
            reply_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert!(outbound_b.lock().await.contains_key(&effect));
        assert!(!admission_a.obligations_clear());
        admission_a.resolve_recovery(&effect);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn recovery_vacuously_resolves_prewrite_guard_without_wire_query() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq: 900,
        };
        {
            let mut guard = harness.admission.mint_guard(0);
            guard.set_effect(effect);
            // Drop models a panic before the intent write became durable.
        }
        let owner = RecoveryOwner {
            peer_fp: harness.peer_fp.clone(),
            admission: Arc::clone(&harness.admission),
            outbound: Arc::clone(&harness.outbound),
            kept_open: Arc::default(),
        };
        let permit = RecoveryPermit::acquire(Arc::new(Mutex::new(()))).await;
        assert_eq!(
            reconcile_peer(
                Arc::clone(&harness.store),
                harness.peer_fp.clone(),
                "peer-ledger-epoch".to_string(),
                harness.handle.clone(),
                pending_status_queries(),
                RecoveryContext {
                    owner: Some(owner),
                    admission: Arc::clone(&harness.admission),
                },
                &permit,
            )
            .await,
            ReconcileResult::Complete
        );
        assert!(harness.no_peer_frame_for(Duration::from_millis(100)).await);
        assert!(harness.admission.obligations_clear());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn recovery_settles_retained_waiter_without_a_second_store_write() {
        for left_out in [false, true] {
            recovery_answers_a_retained_waiter(left_out).await;
        }
    }
    /// With `left_out`, the outcome is longer than this session allows.
    #[cfg(test)]
    async fn recovery_answers_a_retained_waiter(left_out: bool) {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut recovery_session = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let pump = spawn_status_result_pump(
            recovery_session
                .events
                .take()
                .expect("events not yet taken"),
            Arc::clone(&pending),
        );
        let effect = insert_unsettled_effect(&harness, 77);
        let generation = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .session_generation;
        let mut guard = harness.admission.mint_guard(generation);
        guard.set_effect(effect.clone());
        assert!(guard.commit_succeeded());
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
        harness.admission.close("test session loss");
        let owner = RecoveryOwner {
            peer_fp: harness.peer_fp.clone(),
            admission: Arc::clone(&harness.admission),
            outbound: Arc::clone(&harness.outbound),
            kept_open: Arc::default(),
        };
        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            "peer-ledger-epoch".to_string(),
            recovery_session.handle.clone(),
            Arc::clone(&pending),
            Some(owner),
        );
        assert_eq!(
            match recovery_session
                .next_peer_frame(Duration::from_secs(30))
                .await
                .header
            {
                FedHeader::EffectStatus { effect } => effect,
                other => panic!("expected effect_status, got {other:?}"),
            },
            effect
        );
        let body = if left_out { Vec::new() } else { b"recovered".to_vec() };
        let header = effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            "peer-ledger-epoch",
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            left_out,
            true,
        );
        let frame = encode_frame(&header, &body).unwrap();
        recovery_session
            .peer_noise
            .send_all(&mut recovery_session.peer_stream, &frame)
            .await
            .unwrap();

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        match reply_rx.await.unwrap() {
            OutboundReply::Recovery(RecoverySettlement::Recorded { binary: true,
                kind: CallFrameKind::Response,
                body: recovered,
            }) if !left_out => assert_eq!(recovered, body),
            OutboundReply::Recovery(RecoverySettlement::LeftOut {
                kind: CallFrameKind::Response,
            }) if left_out => {}
            _ => panic!("expected typed recovery settlement"),
        }
        guard.accept_recovery_settlement();
        assert!(harness.admission.obligations_clear());
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            if left_out { "intent" } else { "recorded" }
        );
        pump.abort();
        harness.cleanup();
        recovery_session.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn different_epoch_reconnect_settles_prior_rows_ambiguous_before_activation() {
        let same = negotiated_for_incarnation(INC_B);
        assert_eq!(
            dormant_reconnect_recovery_mode("peer-ledger-epoch", &same),
            ActivationRecovery::SynchronousDormant
        );
        let mut bumped = negotiated_for_incarnation("bumped-incarnation");
        bumped.peer_ledger_epoch = "new-peer-ledger-epoch".to_string();
        let mode = dormant_reconnect_recovery_mode("peer-ledger-epoch", &bumped);
        assert_eq!(mode, ActivationRecovery::SynchronousReconnect);

        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let pump = spawn_status_result_pump(
            harness.events.take().expect("events not yet taken"),
            Arc::clone(&pending),
        );
        let effect = insert_unsettled_effect(&harness, 1);
        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            bumped.peer_ledger_epoch.clone(),
            harness.handle.clone(),
            Arc::clone(&pending),
            None,
        );
        let query = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(matches!(
            query.header,
            FedHeader::EffectStatus { effect: ref queried } if queried == &effect
        ));
        send_not_found_status_at_epoch(&mut harness, &effect, &bumped.peer_ledger_epoch, true)
            .await;
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .expect("recovery should finish")
                .unwrap(),
            ReconcileResult::Complete
        );

        // A fresh epoch proves no old execution outcome and must not skip old rows.
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        pump.abort();
        harness.cleanup();
    }
    #[cfg(test)]
    fn call_body(name: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({ "name": name, "arguments": {} })).unwrap()
    }
    #[cfg(test)]
    fn management_call_body(method: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({ "method": method, "params": {} })).unwrap()
    }
    #[cfg(test)]
    fn take_call_surface(
        frame: FedFrame,
    ) -> (EffectRef, CallSurface, Option<bool>, Option<EffectRef>) {
        match frame.header {
            FedHeader::Call {
                effect,
                surface,
                mutating,
                confirmed_watermark,
                ..
            } => (effect, surface, mutating, confirmed_watermark),
            other => panic!("expected call, got {other:?}"),
        }
    }
    #[cfg(test)]
    fn take_call(frame: FedFrame) -> (EffectRef, Option<bool>, Option<EffectRef>) {
        let (effect, surface, mutating, confirmed_watermark) = take_call_surface(frame);
        assert_eq!(surface, CallSurface::Tool);
        (effect, mutating, confirmed_watermark)
    }
    #[cfg(test)]
    async fn run_ledgered_error_terminal(
        code: &str,
    ) -> (Harness, EffectRef, subc_client_rs::HandlerOutcome, Vec<u8>) {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let (effect, mutating, _) =
            take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        assert_eq!(mutating, Some(true));
        let body = serde_json::to_vec(&subc_protocol::ErrorBody::new(
            code.to_string(),
            format!("{code} test terminal"),
        ))
        .unwrap();
        harness.send_terminal(&effect, "error", body.clone()).await;
        let outcome = timeout(Duration::from_secs(30), task)
            .await
            .expect("ledgered terminal should complete the local call")
            .unwrap();
        (harness, effect, outcome, body)
    }
    #[cfg(test)]
    #[test]
    fn effect_status_answer_maps_ledger_outcomes_and_body_caps() {
        let dir = temp_dir("effect-status-answer");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-status";
        let recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &recorded,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer_fp, &recorded, "response", b"recorded-body", false, 0)
            .unwrap();

        let (header_json, body) = effect_status_answer(&store, peer_fp, &recorded, 100);
        let header = parse_header(&header_json).unwrap();
        assert_eq!(body, b"recorded-body");
        assert!(matches!(
            header,
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Recorded,
                k: Some(CallFrameKind::Response),
                body_omitted: false,
                ledger_complete: true,
                ..
            }
        ));

        let (header_json, body) = effect_status_answer(&store, peer_fp, &recorded, 1);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Recorded,
                body_omitted: true,
                ..
            }
        ));

        let complete_miss = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        let (header_json, body) = effect_status_answer(&store, peer_fp, &complete_miss, 100);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ledger_complete: true,
                ..
            }
        ));

        let orphan = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &orphan,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        let (header_json, body) = effect_status_answer(&store, peer_fp, &orphan, 100);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ledger_complete: false,
                ..
            }
        ));

        let expired = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 4,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &expired.incarnation,
                &LedgerMeta {
                    expired_floor_seq: Some(expired.seq),
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        let (header_json, body) = effect_status_answer(&store, peer_fp, &expired, 100);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Expired,
                ledger_complete: true,
                ..
            }
        ));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn effect_status_answer_substitutes_expired_for_confirmed_on_legacy_sessions() {
        let dir = temp_dir("effect-status-confirmed-legacy");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-status";
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 7,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer_fp, &effect, "response", b"settled", false, 0)
            .unwrap();
        store
            .ledger_apply_confirmed_ranges(
                peer_fp,
                &[fed_core::frame::ConfirmedRange {
                    incarnation: effect.incarnation.clone(),
                    from: 7,
                    to: 7,
                }],
            )
            .unwrap();
        store.ledger_prune_due(peer_fp, 100, 100).unwrap();
        assert_eq!(
            store.ledger_lookup_capped(peer_fp, &effect, 4096).unwrap(),
            CappedLedgerAnswer::Confirmed
        );
        let (header_json, body) = effect_status_answer(&store, peer_fp, &effect, 4096);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Expired,
                ledger_complete: true,
                ..
            }
        ));
        let (v2_header, v2_body) =
            effect_status_answer_for_session(&store, peer_fp, &effect, 4096, true, || false);
        assert!(v2_body.is_empty());
        assert!(matches!(
            parse_header(&v2_header).unwrap(),
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Confirmed,
                ..
            }
        ));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
