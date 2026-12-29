
    #[cfg(test)]
    #[tokio::test]
    async fn closed_accept_queue_warns_that_peer_runtime_is_gone() {
        crate::rdv_control::install_test_logger();
        let (root, store, peer_key, router, accepted_rx) =
            accept_queue_router_for_test("accept-queue-closed-log");
        let peer_fingerprint = peer_key.public().fingerprint();
        let mark = crate::rdv_control::install_test_logger();
        drop(accepted_rx);

        route_authenticated_connection_for_test(&router, &peer_key).await;
        let warnings = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|record| {
                record.target == "runtime"
                    && record.level == tracing::Level::WARN
                    && record.message.contains(&peer_fingerprint)
            })
            .collect::<Vec<_>>();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].message.contains("peer runtime is gone"));

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// Fence each refusal in the PRE-SESSION accept gate individually.
    ///
    /// `AcceptRouter::route` runs before any peer session exists, so it is
    /// upstream of every admission conjunction: a peer refused here never
    /// reaches the gates that were fenced separately. It had exactly one test,
    /// covering the malformed-tombstone path, and effect-deletion showed that
    /// test carrying every other refusal on its back -- neutering the local
    /// membership gate, the transient tombstone set, or the durable tombstone
    /// check left the whole workspace green.
    ///
    /// The reason one test could not fence them is ordering: the sole existing
    /// case arrives with a malformed tombstone, so the tombstone check refuses
    /// first and every later guard is shadowed. Each case here satisfies every
    /// guard except the one under test, and the RE-ADMIT between cases is what
    /// proves it -- if some other guard were still refusing, the peer would not
    /// arrive and the refusal above would have proved nothing.
    #[cfg(test)]
    #[tokio::test]
    async fn accept_router_fences_each_refusal_in_the_pre_session_gate() {
        let peer_key = DeviceKeypair::generate().unwrap();
        let peer_public = peer_key.public();
        let root = temp_dir("accept-router-fences");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        store
            .roster_commit(peer_public, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();

        let local_membership = Arc::new(LocalMembershipAuthority::new());
        local_membership.publish_entry(RosterEntry::local(LocalTrust::Verified, 0));
        let router = AcceptRouter::new_with_roster(
            Arc::clone(&store),
            RosterAuthority::new(),
            Some(Arc::clone(&local_membership)),
        );
        let (accepted_tx, mut accepted_rx) = mpsc::channel(2);
        router.register(peer_public, accepted_tx);
        let admits = accept_router_admits;

        // Positive control: with every guard satisfied the peer is admitted, so
        // the refusals below cannot be satisfied by a router that refuses all.
        assert!(
            admits(&router, &mut accepted_rx, &peer_key, Duration::from_secs(30)).await,
            "a verified, untombstoned peer must be admitted, or no refusal below \
             means anything"
        );

        // 1. The LOCAL membership gate: this node's own org standing, checked
        //    before anything about the peer.
        local_membership.latch_downgrade(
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
        );
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key, Duration::from_millis(200)).await,
            "an accepted connection must be refused while this node's own \
             membership does not admit new work"
        );
        // Restore strictly newer on both monotonic axes: an entry carrying
        // `membership_epoch: None` over `Some(9)` is silently refused as stale.
        local_membership.publish_entry(RosterEntry {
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
        });
        assert!(
            admits(&router, &mut accepted_rx, &peer_key, Duration::from_secs(30)).await,
            "restoring local membership must re-admit -- otherwise the refusal \
             above came from some OTHER guard"
        );

        // 2. The TRANSIENT roster refusal set, an in-memory fence used while a
        //    durable write is failing.
        router.publish_roster_refusal(peer_public);
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key, Duration::from_millis(200)).await,
            "an accepted connection must be refused while the peer sits in the \
             transient roster-refusal set"
        );
        router.confirm_roster_grant(peer_public);
        assert!(
            admits(&router, &mut accepted_rx, &peer_key, Duration::from_secs(30)).await,
            "clearing the transient refusal must re-admit"
        );

        // 3. The TRANSIENT tombstone set: the in-memory fence held while a
        //    revocation's durable write is still pending. This is the guard the
        //    pre-existing malformed-tombstone test could never reach, because
        //    that peer has no roster entry at all and the roster guard refuses
        //    first -- the shadowing this whole sweep exists to find.
        router.publish_tombstone_locked(peer_public, Some(5), "enrollment-5");
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key, Duration::from_millis(200)).await,
            "an accepted connection must be refused while a revocation is held in \
             the transient tombstone set, before its durable write lands"
        );
        router.confirm_tombstone_durable(peer_public, Some(5), "enrollment-5");
        assert!(
            admits(&router, &mut accepted_rx, &peer_key, Duration::from_secs(30)).await,
            "clearing the transient tombstone must re-admit"
        );

        // 4. The roster check: a peer whose stored roster entry is no longer
        //    verified must be refused. This case runs BEFORE the durable
        //    tombstone in step 5: that tombstone cannot be lifted and refuses
        //    the peer by itself, so after it every refusal would come from the
        //    tombstone and this case could not show the roster check refusing.
        store
            .roster_commit(peer_public, RosterEntry::local(LocalTrust::Pending, 1))
            .unwrap();
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key, Duration::from_millis(200)).await,
            "an accepted connection must be refused once the peer's roster entry \
             is no longer verified"
        );
        store
            .roster_commit(peer_public, RosterEntry::local(LocalTrust::Verified, 2))
            .unwrap();
        assert!(
            admits(&router, &mut accepted_rx, &peer_key, Duration::from_secs(30)).await,
            "re-verifying the roster entry must re-admit"
        );

        // 5. The durable tombstone, with the peer otherwise admissible (roster
        //    verified, no transient tombstone). This is what makes it a test of
        //    the tombstone itself: in the separate test that feeds malformed
        //    tombstone history, the roster check refuses the peer first. A
        //    durable tombstone cannot be lifted, so it runs last and there is
        //    no re-admit step.
        store
            .rdv_append_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer_public.to_hex(),
                enrollment_id: "enrollment-9".to_string(),
                generation: DecimalString::from(1u64),
                supersession_generation: Some(DecimalString::from(9u64)),
                issued_at_ms: DecimalString::from(1u64),
            })
            .unwrap();
        assert!(
            !admits(&router, &mut accepted_rx, &peer_key, Duration::from_millis(200)).await,
            "an accepted connection must be refused once the peer is durably \
             tombstoned"
        );

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// Drive one REAL accepted connection from `peer_key` through the router's
    /// production path, and report whether it reached the registered peer.
    #[cfg(test)]
    async fn accept_router_admits(
        router: &AcceptRouter,
        rx: &mut mpsc::Receiver<AcceptedConnection>,
        peer_key: &DeviceKeypair,
        wait: Duration,
    ) -> bool {
        let peer_public = peer_key.public();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let listener_key = DeviceKeypair::generate().unwrap();
        let listener_public = listener_key.public();
        let pins = [peer_public];
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let session = respond(&mut stream, std::sync::Arc::new(listener_key.clone()), &pins).await.unwrap();
            router.route_task(stream, session).await.unwrap();
        };
        let dial = async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let _session = initiate(&mut stream, std::sync::Arc::new(peer_key.clone()), listener_public)
                .await
                .unwrap();
        };
        tokio::join!(accept, dial);
        timeout(wait, rx.recv()).await.is_ok()
    }
    /// Authenticate one REAL connection from `peer_key` and hand it to the
    /// router. Returns the routing job and the dialing side's socket, which
    /// reads end-of-file once the router has dropped the connection.
    #[cfg(test)]
    async fn start_accept_route(
        router: &AcceptRouter,
        peer_key: &DeviceKeypair,
    ) -> (crate::blocking::BlockingTask<()>, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let listener_key = DeviceKeypair::generate().unwrap();
        let listener_public = listener_key.public();
        let pins = [peer_key.public()];
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let session = respond(&mut stream, std::sync::Arc::new(listener_key.clone()), &pins)
                .await
                .unwrap();
            (stream, session)
        };
        let dial = async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            initiate(&mut stream, std::sync::Arc::new(peer_key.clone()), listener_public)
                .await
                .unwrap();
            stream
        };
        let ((stream, session), remote) = tokio::join!(accept, dial);
        (router.route_task(stream, session), remote)
    }
    /// Routing an authenticated socket runs blocking store checks. While they
    /// stall, further sockets must not each start another job and stay open:
    /// past the routing bound a socket is closed at once, and when routing
    /// resumes every slot is released.
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_accept_routing_closes_sockets_past_its_bound() {
        use tokio::io::AsyncReadExt;
        let key = DeviceKeypair::generate().unwrap();
        let (root, store) = store_with_reenrolled_peer("accept-routing-bound", key.public());
        store
            .roster_commit(key.public(), RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        let membership = LocalMembershipAuthority::new();
        let router = AcceptRouter::new_with_roster(
            store,
            RosterAuthority::new(),
            Some(Arc::clone(&membership)),
        );
        let (tx, mut rx) = mpsc::channel(ACCEPT_ROUTING_LIMIT + 1);
        router.register(key.public(), tx);
        // Every routing job takes the membership admission barrier first, so
        // holding it stalls routing the way a slow store would.
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn({
            let membership = Arc::clone(&membership);
            move || {
                let _barrier = membership.admission_barrier();
                held_tx.send(()).unwrap();
                let _ = release_rx.recv();
            }
        });
        held_rx.recv().unwrap();

        let mut stalled = Vec::new();
        for _ in 0..ACCEPT_ROUTING_LIMIT {
            stalled.push(start_accept_route(&router, &key).await);
        }
        let (excess, mut excess_remote) = start_accept_route(&router, &key).await;
        let mut byte = [0_u8; 1];
        let read = timeout(Duration::from_secs(30), excess_remote.read(&mut byte))
            .await
            .expect("a socket past the routing bound stayed open while routing stalled");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "the excess socket must be closed, got {read:?}"
        );
        excess.await.unwrap();

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        let mut remotes = Vec::new();
        for (task, remote) in stalled {
            task.await.unwrap();
            remotes.push(remote);
        }
        for _ in 0..ACCEPT_ROUTING_LIMIT {
            rx.try_recv()
                .expect("every stalled socket within the bound is routed once routing resumes");
        }
        assert_eq!(
            router.inner.routing_permits.available_permits(),
            ACCEPT_ROUTING_LIMIT,
            "finished routing jobs must release their slots"
        );
        drop(remotes);
        drop(router);
        std::fs::remove_dir_all(root).ok();
    }
    /// A store in which `peer` was tombstoned and then re-enrolled past that
    /// tombstone, so its tombstone lookup reads cleanly and admits it.
    #[cfg(test)]
    fn store_with_reenrolled_peer(tag: &str, peer: PublicKey) -> (PathBuf, Arc<FedStore>) {
        let root = temp_dir(tag);
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        store
            .rdv_append_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "enrollment-5".to_string(),
                generation: DecimalString::from(1u64),
                supersession_generation: Some(DecimalString::from(5u64)),
                issued_at_ms: DecimalString::from(1u64),
            })
            .unwrap();
        store
            .rdv_record_supersession(peer, 9, "enrollment-9", 1)
            .unwrap();
        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "re-enrollment past the tombstone must readmit the peer"
        );
        (root, store)
    }
    /// Make every later tombstone lookup for `peer` FAIL, as opposed to
    /// finding malformed history (which reads as tombstoned): the supersession
    /// generation the lookup parses is no longer a number.
    #[cfg(test)]
    fn break_tombstone_lookup(root: &std::path::Path, peer: PublicKey) {
        let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
        conn.execute(
            "UPDATE rdv_supersession SET superseded_through_generation = 'not-a-number'
              WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
        )
        .unwrap();
    }
    /// A tombstone lookup error says nothing about whether the peer was
    /// revoked, so the connection manager must treat it as tombstoned.
    #[cfg(test)]
    #[test]
    fn connection_manager_tombstone_lookup_error_fails_closed() {
        let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let (root, store) =
            store_with_reenrolled_peer("tombstone-lookup-error-manager", peer.public_key);
        assert!(
            !ConnectionManager::is_tombstoned(&store, &peer, &PeerAdmission::new()),
            "a readable history that re-admits the peer must not refuse it, or the \
             refusal below proves nothing"
        );
        break_tombstone_lookup(&root, peer.public_key);
        assert!(
            store.rdv_is_tombstoned(peer.public_key).is_err(),
            "the lookup itself must fail for this case to reach the error path"
        );
        assert!(
            ConnectionManager::is_tombstoned(&store, &peer, &PeerAdmission::new()),
            "a failed tombstone lookup must refuse a possibly revoked peer"
        );
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// The accept-time tombstone check fails closed: a lookup error refuses the
    /// accepted connection, where the same peer with a readable history is
    /// admitted.
    #[cfg(test)]
    #[tokio::test]
    async fn accept_router_tombstone_lookup_error_refuses_accepted_connection() {
        let peer_key = DeviceKeypair::generate().unwrap();
        let peer_public = peer_key.public();
        let (root, store) =
            store_with_reenrolled_peer("tombstone-lookup-error-accept", peer_public);
        store
            .roster_commit(peer_public, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        let local_membership = Arc::new(LocalMembershipAuthority::new());
        local_membership.publish_entry(RosterEntry::local(LocalTrust::Verified, 0));
        let router = AcceptRouter::new_with_roster(
            Arc::clone(&store),
            RosterAuthority::new(),
            Some(Arc::clone(&local_membership)),
        );
        let (accepted_tx, mut accepted_rx) = mpsc::channel(2);
        router.register(peer_public, accepted_tx);

        assert!(
            accept_router_admits(&router, &mut accepted_rx, &peer_key, Duration::from_secs(30)).await,
            "a verified peer with a readable, re-enrolled history must be admitted, \
             or the refusal below proves nothing"
        );
        break_tombstone_lookup(&root, peer_public);
        assert!(
            store.rdv_is_tombstoned(peer_public).is_err(),
            "the lookup itself must fail for this case to reach the error path"
        );
        assert!(
            !accept_router_admits(&router, &mut accepted_rx, &peer_key, Duration::from_millis(200)).await,
            "an accepted connection must be refused when the tombstone lookup fails"
        );

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn accept_router_malformed_tombstone_summary_refuses_accepted_connection() {
        let peer_key = DeviceKeypair::generate().unwrap();
        let peer_public = peer_key.public();
        let (root, store) = store_with_malformed_tombstone(peer_public);
        assert!(
            store.rdv_is_tombstoned(peer_public).unwrap(),
            "malformed tombstone history must be represented as a permanent ban"
        );

        let router = AcceptRouter::new(Arc::clone(&store));
        let (accepted_tx, mut accepted_rx) = mpsc::channel(1);
        router.register(peer_public, accepted_tx);

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let listener_key = DeviceKeypair::generate().unwrap();
        let listener_public = listener_key.public();
        let pins = [peer_public];
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let session = respond(&mut stream, std::sync::Arc::new(listener_key.clone()), &pins).await.unwrap();
            router.route_task(stream, session).await.unwrap();
        };
        let dial = async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let _session = initiate(&mut stream, std::sync::Arc::new(peer_key.clone()), listener_public)
                .await
                .unwrap();
        };
        tokio::join!(accept, dial);

        // Invariant: malformed durable history fails closed, so the peer is refused.
        assert!(
            timeout(Duration::from_millis(100), accepted_rx.recv())
                .await
                .is_err(),
            "an accepted connection must not reach a peer with malformed tombstone history"
        );

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    // This test stays in this in-crate module because it must construct the
    // private ActivePeerSession and close the private PeerControlHandle channel
    // that ConnectionManager selects on. Moving it to tests/ would lose access
    // to that real control_rx edge and would risk replacing it with an unrelated
    // task-abort stand-in.
    #[cfg(test)]
    #[tokio::test]
    async fn closed_peer_control_channel_does_not_trip_active_session_reaper() {
        const KEEPALIVE_MS: u64 = 1_000;
        const STALENESS_WINDOW: Duration = Duration::from_millis(KEEPALIVE_MS * 3);
        const ASSERTION_WINDOW: Duration = Duration::from_millis(KEEPALIVE_MS * 6);
        assert!(ASSERTION_WINDOW > STALENESS_WINDOW);

        let (mut active, right_task) = active_tcp_session(KEEPALIVE_MS).await;
        let (_accepted_tx, mut accepted_rx) = mpsc::channel(1);
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let control_handle = PeerControlHandle { tx: control_tx };
        let shutdown = CancellationToken::new();
        let admission = PeerAdmission::new();

        assert!(
            timeout(
                ASSERTION_WINDOW,
                wait_active_event(
                    &mut active,
                    &mut accepted_rx,
                    &mut control_rx,
                    &shutdown,
                    None,
                    &admission
                ),
            )
            .await
            .is_err(),
            "the managed session closed before the control channel was dropped"
        );

        drop(control_handle);
        assert!(
            control_rx.is_closed(),
            "dropping the handle closes control_rx"
        );

        assert!(
            timeout(
                ASSERTION_WINDOW,
                wait_active_event(
                    &mut active,
                    &mut accepted_rx,
                    &mut control_rx,
                    &shutdown,
                    None,
                    &admission
                ),
            )
            .await
            .is_err(),
            "closed control_rx must not make ConnectionManager leave the established session"
        );

        active.handle.bye(SHUTDOWN_BYE).await.unwrap();
        let close = match wait_active_event(
            &mut active,
            &mut accepted_rx,
            &mut control_rx,
            &shutdown,
            None,
            &admission,
        )
        .await
        {
            ActiveEvent::SessionClosed(reason) => reason,
            ActiveEvent::Accepted(_) => panic!("accepted duplicate session after bye"),
            ActiveEvent::AcceptedClosed => panic!("accepted channel closed after bye"),
            ActiveEvent::Control(_) => panic!("control command received after bye"),
            ActiveEvent::ControlClosed => panic!("control channel closed after bye"),
            ActiveEvent::NoticesClosed => panic!("session notice channel closed after bye"),
            ActiveEvent::Shutdown => panic!("shutdown won after bye"),
            ActiveEvent::RelayDialFinished(_) | ActiveEvent::Prepared(_) => {
                panic!("standalone active wait cannot receive manager tasks")
            }
            ActiveEvent::RekeyDue(_) | ActiveEvent::DrainReady => panic!("unexpected rotation"),
        };
        assert!(
            matches!(close, CloseReason::LocalBye { ref code } if code == SHUTDOWN_BYE),
            "managed side must close only from explicit teardown, got {close:?}"
        );
        let right_close = right_task.await.unwrap();
        assert!(
            matches!(right_close, CloseReason::PeerBye { ref code } if code == SHUTDOWN_BYE),
            "peer side must see only explicit teardown, got {right_close:?}"
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn split_brain_guard_detects_live_link_without_active_owner() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let active: Option<ActivePeerSession> = None;
        assert!(
            link_has_live_session_without_manager_owner(&active, &harness.link_handle),
            "guard must fire when PeerLink has a live session but ConnectionManager has no owner"
        );

        let empty_link = PeerLinkHandle::new();
        assert!(
            !link_has_live_session_without_manager_owner(&active, &empty_link),
            "guard must stay silent when no live PeerLink session exists"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    async fn active_tcp_session(
        keepalive_ms: u64,
    ) -> (ActivePeerSession, tokio::task::JoinHandle<CloseReason>) {
        let left_key = DeviceKeypair::generate().unwrap();
        let right_key = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let left_pub = left_key.public();
        let right_pub = right_key.public();

        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.set_nodelay(true);
            let pinned = [left_pub];
            let mut noise = respond(&mut stream, std::sync::Arc::new(right_key.clone()), &pinned).await.unwrap();
            let ours = params("right", INC_B, &[FEATURE_EFFECTS_V1], keepalive_ms);
            let negotiated = exchange_hello(&mut stream, &mut noise, &ours)
                .await
                .unwrap();
            (stream, noise, negotiated, ours)
        };

        let dial = async {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _ = stream.set_nodelay(true);
            let mut noise = initiate(&mut stream, std::sync::Arc::new(left_key.clone()), right_pub).await.unwrap();
            let ours = params(
                "left",
                "1777d7c4-4245-476a-b5b0-658f375c8df6",
                &[FEATURE_EFFECTS_V1],
                keepalive_ms,
            );
            let negotiated = exchange_hello(&mut stream, &mut noise, &ours)
                .await
                .unwrap();
            (stream, noise, negotiated, ours)
        };

        let ((left_stream, left_noise, left_negotiated, left_params), right) =
            tokio::join!(dial, accept);
        let (right_stream, right_noise, right_negotiated, right_params) = right;
        let left = active_from_driver(
            Box::new(left_stream),
            left_noise,
            left_negotiated,
            left_params,
            left_pub,
        );
        let right = close_task_from_driver(
            Box::new(right_stream),
            right_noise,
            right_negotiated,
            right_params,
        );
        (left, right)
    }
    #[cfg(test)]
    async fn established_session(
        carrier: ArbitrationCarrier,
        keepalive_ms: u64,
        local_attempt_id: &str,
    ) -> (
        BoxedSessionStream,
        NoiseSession,
        NegotiatedSession,
        HelloParams,
        PublicKey,
        tokio::task::JoinHandle<CloseReason>,
    ) {
        let left_key = DeviceKeypair::generate().unwrap();
        let right_key = DeviceKeypair::generate().unwrap();
        let left_pub = left_key.public();
        let right_pub = right_key.public();
        let left_params = {
            let mut params = params(
                "left",
                "1777d7c4-4245-476a-b5b0-658f375c8df6",
                &[FEATURE_EFFECTS_V1],
                keepalive_ms,
            );
            params.connection_attempt_id = Some(local_attempt_id.to_string());
            params
        };
        let right_params = params("right", INC_B, &[FEATURE_EFFECTS_V1], keepalive_ms);

        match carrier {
            ArbitrationCarrier::Tcp => {
                let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
                let addr = listener.local_addr().unwrap();
                let accept = async {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let _ = stream.set_nodelay(true);
                    let pinned = [left_pub];
                    let mut noise = respond(&mut stream, std::sync::Arc::new(right_key.clone()), &pinned).await.unwrap();
                    let negotiated = exchange_hello(&mut stream, &mut noise, &right_params)
                        .await
                        .unwrap();
                    (stream, noise, negotiated, right_params)
                };
                let dial = async {
                    let mut stream = TcpStream::connect(addr).await.unwrap();
                    let _ = stream.set_nodelay(true);
                    let mut noise = initiate(&mut stream, std::sync::Arc::new(left_key.clone()), right_pub).await.unwrap();
                    let negotiated = exchange_hello(&mut stream, &mut noise, &left_params)
                        .await
                        .unwrap();
                    (stream, noise, negotiated, left_params)
                };
                let ((left_stream, left_noise, left_negotiated, left_params), right) =
                    tokio::join!(dial, accept);
                let (right_stream, right_noise, right_negotiated, right_params) = right;
                let right = close_task_from_driver(
                    Box::new(right_stream),
                    right_noise,
                    right_negotiated,
                    right_params,
                );
                (
                    Box::new(left_stream) as BoxedSessionStream,
                    left_noise,
                    left_negotiated,
                    left_params,
                    left_pub,
                    right,
                )
            }
            ArbitrationCarrier::Ws => {
                let (left_raw, right_raw) = tokio::io::duplex(1 << 20);
                let mut left_stream = WsCarrier::new(
                    WebSocketStream::from_raw_socket(left_raw, Role::Client, None).await,
                );
                let mut right_stream = WsCarrier::new(
                    WebSocketStream::from_raw_socket(right_raw, Role::Server, None).await,
                );
                let pinned = [left_pub];
                let (left_noise, right_noise) = tokio::join!(
                    initiate(&mut left_stream, std::sync::Arc::new(left_key.clone()), right_pub),
                    respond(&mut right_stream, std::sync::Arc::new(right_key.clone()), &pinned),
                );
                let (mut left_noise, mut right_noise) = (left_noise.unwrap(), right_noise.unwrap());
                let (left_negotiated, right_negotiated) = tokio::join!(
                    exchange_hello(&mut left_stream, &mut left_noise, &left_params),
                    exchange_hello(&mut right_stream, &mut right_noise, &right_params),
                );
                let right = close_task_from_driver(
                    Box::new(right_stream),
                    right_noise,
                    right_negotiated.unwrap(),
                    right_params,
                );
                (
                    Box::new(left_stream) as BoxedSessionStream,
                    left_noise,
                    left_negotiated.unwrap(),
                    left_params,
                    left_pub,
                    right,
                )
            }
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn tcp_and_ws_double_win_keeps_one_survivor_and_never_byes_it() {
        let (
            active_stream,
            active_noise,
            active_negotiated,
            active_params,
            initiator_pubkey,
            tcp_peer,
        ) = established_session(
            ArbitrationCarrier::Tcp,
            1_000,
            "0000000000000000000000000000000a",
        )
        .await;
        let mut active = active_from_driver(
            active_stream,
            active_noise,
            active_negotiated,
            active_params,
            initiator_pubkey,
        );
        active.candidate.connection_attempt_id_hex =
            Some("0000000000000000000000000000000a".to_string());

        let (mut ws_stream, mut ws_noise, _ws_negotiated, _ws_params, _, ws_peer) =
            established_session(
                ArbitrationCarrier::Ws,
                1_000,
                "0000000000000000000000000000000b",
            )
            .await;
        let losing_candidate = SessionCandidate {
            connection_attempt_id_hex: Some("0000000000000000000000000000000b".to_string()),
            initiator_pubkey,
        };

        assert_eq!(
            choose_session_winner(&active.candidate, &losing_candidate).unwrap(),
            SessionWinner::First,
            "the lower attempt id must keep the tcp winner even when the challenger is ws"
        );

        send_bye_bounded(
            &mut ws_stream,
            &mut ws_noise,
            DUPLICATE_SESSION_BYE,
            "duplicate session lost deterministic arbitration",
        )
        .await
        .expect("the losing session's bye is delivered");
        let ws_close = ws_peer.await.unwrap();
        assert!(
            matches!(ws_close, CloseReason::PeerBye { ref code } if code == DUPLICATE_SESSION_BYE),
            "the ws challenger must receive the duplicate-session bye, got {ws_close:?}"
        );
        assert!(
            timeout(Duration::from_millis(250), tcp_peer).await.is_err(),
            "the surviving tcp session must not receive a duplicate-session bye"
        );
        active.handle.bye(SHUTDOWN_BYE).await.unwrap();
        let _ = active.task.await.unwrap();
    }
    /// A peer that closes its session and redials at once must get its new
    /// session. The old session's driver has stopped and its socket is closed,
    /// but the old session task is held open by a barrier, standing in for the
    /// close work that runs before the manager observes the task's end and
    /// clears its active slot. Both candidates carry no attempt id and the
    /// same initiator key, so ordinary arbitration keeps the incumbent; a
    /// session that can no longer carry frames must not be that incumbent.
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redial_after_visible_close_is_not_refused_as_duplicate() {
        redial_after_visible_close_case(SHUTDOWN_BYE, false).await;
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn rotation_bye_enqueued_contender_obeys_ordinary_arbitration() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _, _) = harness.peer_session(None, None);
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let mut manager = ConnectionManager::new(PeerRuntime {
            shared: Arc::clone(&session.shared),
            peer: Arc::clone(&session.peer),
            origin: PeerOrigin::StaticProfile,
            admission: Arc::clone(&harness.admission),
            mutating_lane: Arc::clone(&harness.lane),
            accepted_rx,
            control_rx,
        });
        let (stream, noise, negotiated, ours, initiator_pubkey, peer_task) = established_session(
            ArbitrationCarrier::Tcp,
            1_000,
            "0000000000000000000000000000000a",
        )
        .await;
        let (driver, handle, _events) = SessionDriver::new(stream, noise, negotiated.clone(), ours);
        let mut active = Some(ActivePeerSession {
            hub_pairing: None,
            candidate: SessionCandidate {
                connection_attempt_id_hex: Some("0000000000000000000000000000000a".to_string()),
                initiator_pubkey,
            },
            handle: handle.clone(),
            last_heard: just_heard(),
            task: tokio::spawn(std::future::pending()),
            notices: mpsc::channel(1).1,
            carrier: CarrierKind::Tcp,
            negotiated,
        });
        handle.bye(FED_REKEY_BYE).await.unwrap();
        assert!(!handle.is_closed(), "bye is enqueued, not yet written");
        let (
            challenger_stream,
            challenger_noise,
            challenger_negotiated,
            challenger_ours,
            _,
            challenger_peer,
        ) = established_session(
            ArbitrationCarrier::Tcp,
            1_000,
            "0000000000000000000000000000000b",
        )
        .await;
        let prepared = PreparedSession {
            hub_pairing: None,
            limits: None,
            settled_hello_log: None,
            remote_pairing_generation: None,
            stream: challenger_stream,
            noise: challenger_noise,
            negotiated: challenger_negotiated,
            ours: challenger_ours,
            candidate: SessionCandidate {
                connection_attempt_id_hex: Some("0000000000000000000000000000000b".to_string()),
                initiator_pubkey,
            },
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            own_record_hello: OwnRecordHello::default(),
        };
        let mut dormant = None;
        tokio::time::timeout(
            Duration::from_secs(30),
            manager.admit_prepared(&mut active, &mut dormant, prepared),
        )
        .await
        .expect("ordinary arbitration cannot wait for an enqueued rotation bye");
        assert!(active.is_some());
        assert!(dormant.is_none());
        assert!(
            matches!(challenger_peer.await.unwrap(), CloseReason::PeerBye { code } if code == DUPLICATE_SESSION_BYE)
        );
        active.take().unwrap().task.abort();
        drop(driver);
        peer_task.abort();
        drop(session);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn relay_dormant_retirement_failed_activation_restores_grace_owner() {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::{protocol::CloseFrame, Message};
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            ..
        } = dormant_relay_test_manager("retired-relay-dormant");
        let left_key = DeviceKeypair::generate().unwrap();
        let right_key = DeviceKeypair::generate().unwrap();
        let (left_raw, right_raw) = tokio::io::duplex(1 << 20);
        let mut left =
            WsCarrier::new(WebSocketStream::from_raw_socket(left_raw, Role::Client, None).await);
        let mut right =
            WsCarrier::new(WebSocketStream::from_raw_socket(right_raw, Role::Server, None).await);
        let pinned = [left_key.public()];
        let (left_noise, right_noise) = tokio::join!(
            initiate(&mut left, std::sync::Arc::new(left_key.clone()), right_key.public()),
            respond(&mut right, std::sync::Arc::new(right_key.clone()), &pinned)
        );
        let (mut left_noise, mut right_noise) = (left_noise.unwrap(), right_noise.unwrap());
        let ours = params("left", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
        let theirs = params("right", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
        let (negotiated, _) = tokio::join!(
            exchange_hello(&mut left, &mut left_noise, &ours),
            exchange_hello(&mut right, &mut right_noise, &theirs)
        );
        let mut incumbent = active_from_driver(
            Box::new(left),
            left_noise,
            negotiated.unwrap(),
            ours,
            left_key.public(),
        );
        incumbent.carrier = CarrierKind::RelayWs;
        manager.link.session.install(incumbent.handle.clone());
        let mut active = None;
        manager.install_active_session(&mut active, incumbent);
        right
            .into_inner()
            .send(Message::Close(Some(CloseFrame {
                code: 4000.into(),
                reason: "dormant".into(),
            })))
            .await
            .unwrap();
        timeout(Duration::from_secs(30), async {
            while !active.as_ref().unwrap().handle.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dormant relay session did not close");
        let (stream, noise, negotiated, ours, public, peer_task) = established_session(
            ArbitrationCarrier::Tcp,
            60_000,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .await;
        let prepared = PreparedSession {
            hub_pairing: None,
            limits: None,
            settled_hello_log: None,
            remote_pairing_generation: None,
            stream,
            noise,
            negotiated,
            ours,
            candidate: SessionCandidate {
                connection_attempt_id_hex: None,
                initiator_pubkey: public,
            },
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            own_record_hello: OwnRecordHello::default(),
        };
        manager
            .link
            .fail_next_activation
            .store(true, Ordering::SeqCst);
        let mut dormant = None;
        manager
            .admit_prepared(&mut active, &mut dormant, prepared)
            .await;
        assert!(active.is_none());
        let mut dormant = dormant.expect("failed dormant activation must restore grace owner");
        assert!(dormant.deadline > dormant.since);
        assert_eq!(
            dormant.deadline.duration_since(dormant.since),
            Duration::from_millis(manager.peer().reconnect_grace_ms)
        );
        assert!(peer_link_is(&manager.link, "dormant"));
        dormant.deadline = Instant::now();
        assert!(matches!(
            manager.run_dormant_turn(dormant).await,
            DormantTransition::Cleared
        ));
        assert!(peer_link_is(&manager.link, "down"));
        peer_task.abort();
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn rotation_retirement_installs_successor_without_dormancy_or_duplicate_bye() {
        redial_after_visible_close_case(FED_REKEY_NEEDED_BYE, false).await;
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn rotation_failed_activation_arms_retained_gate_and_resets_backoff() {
        redial_after_visible_close_case(FED_REKEY_NEEDED_BYE, true).await;
    }
    #[cfg(test)]
    async fn redial_after_visible_close_case(close_code: &str, fail_activation: bool) {
        const INC_REDIAL: &str = "7c1e5b0a-3f2d-4e8a-9b6c-1d2e3f4a5b6c";
        let root = temp_dir("redial-after-visible-close");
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
                  "session": "redial-after-visible-close"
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
        let admission = PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
            peer_public,
            Arc::clone(&health),
            peer.name.clone(),
            DEFAULT_MAX_BODY_BYTES,
        ));
        let mut manager = ConnectionManager::new(PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        });
        // Both sessions use the peer's static key and carry no connection
        // attempt id. With equal candidates, ordinary arbitration keeps the
        // incumbent, so the redial can only win if the closed session is
        // excluded from arbitration.
        let candidate = SessionCandidate {
            connection_attempt_id_hex: None,
            initiator_pubkey: peer_public,
        };
        let pinned_peer = [peer_public];

        // Session 1: established, then installed as the manager's active session.
        let (mut local_one, mut peer_one) = tokio::io::duplex(1 << 20);
        let (local_noise, peer_noise) = tokio::join!(
            respond(&mut local_one, local_key.clone(), &pinned_peer),
            initiate(&mut peer_one, std::sync::Arc::new(peer_key.clone()), local_public),
        );
        let (mut local_noise, mut peer_one_noise) = (local_noise.unwrap(), peer_noise.unwrap());
        let local_hello = params("local", store.incarnation(), &[FEATURE_EFFECTS_V1], 1_000);
        let peer_hello = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 1_000);
        let (local_negotiated, peer_negotiated) = tokio::join!(
            exchange_hello(&mut local_one, &mut local_noise, &local_hello),
            exchange_hello(&mut peer_one, &mut peer_one_noise, &peer_hello),
        );
        let local_negotiated = local_negotiated.unwrap();
        peer_negotiated.unwrap();
        let (driver, handle, mut events) = SessionDriver::new(
            Box::new(local_one) as BoxedSessionStream,
            local_noise,
            local_negotiated.clone(),
            local_hello,
        );
        let driver_task = tokio::spawn(driver.run());
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let reason = loop {
                match events.recv().await {
                    Some(SessionEvent::Closed(reason)) => break reason,
                    Some(_) => {}
                    None => panic!("session 1 driver ended without a Closed event"),
                }
            };
            // The barrier: session 1's owner has seen the close but has not
            // finished, so the manager still holds session 1 in its slot.
            let _ = release_rx.await;
            driver_task.await.unwrap();
            reason
        });
        let mut active = None;
        if close_code == FED_REKEY_NEEDED_BYE {
            manager
                .link
                .session
                .install_with_generation(handle.clone(), 1);
            manager.backoff = Duration::from_secs(30);
        }
        manager.install_active_session(
            &mut active,
            ActivePeerSession {
                hub_pairing: None,
                candidate: candidate.clone(),
                handle,
                last_heard: just_heard(),
                task,
                notices: mpsc::channel(1).1,
                carrier: CarrierKind::Tcp,
                negotiated: local_negotiated,
            },
        );

        // The peer closes session 1 and waits until the close is visible: EOF.
        send_bye_bounded(&mut peer_one, &mut peer_one_noise, close_code, "redial")
            .await
            .unwrap();
        let mut drained = [0_u8; 4096];
        loop {
            let read = timeout(
                Duration::from_secs(30),
                tokio::io::AsyncReadExt::read(&mut peer_one, &mut drained),
            )
            .await
            .expect("session 1 never closed after the peer's bye")
            .unwrap();
            if read == 0 {
                break;
            }
        }
        assert!(
            !active.as_ref().unwrap().task.is_finished(),
            "session 1 must still be held in the close window"
        );
        let rotation_gate = if close_code == FED_REKEY_NEEDED_BYE {
            manager
                .link
                .admission
                .set_rotating(&manager.link.session, 1);
            match &*manager.link.session.state.lock().unwrap() {
                PeerLinkState::Draining { gate, .. } => Some(Arc::clone(gate)),
                _ => panic!("rotation must retain the retiring handle"),
            }
        } else {
            None
        };

        // Session 2: the immediate redial with the same key.
        let (mut local_two, mut peer_two) = tokio::io::duplex(1 << 20);
        let (local_noise, peer_noise) = tokio::join!(
            respond(&mut local_two, local_key.clone(), &pinned_peer),
            initiate(&mut peer_two, std::sync::Arc::new(peer_key.clone()), local_public),
        );
        let (mut local_noise, mut peer_two_noise) = (local_noise.unwrap(), peer_noise.unwrap());
        let local_hello = params("local", store.incarnation(), &[FEATURE_EFFECTS_V1], 1_000);
        let peer_hello = params("peer", INC_REDIAL, &[FEATURE_EFFECTS_V1], 1_000);
        let (local_negotiated, peer_negotiated) = tokio::join!(
            exchange_hello(&mut local_two, &mut local_noise, &local_hello),
            exchange_hello(&mut peer_two, &mut peer_two_noise, &peer_hello),
        );
        let peer_negotiated = peer_negotiated.unwrap();
        let mut peer_wire = ActivationPeer {
            stream: peer_two,
            noise: peer_two_noise,
            records: RecordReader::new(),
            assembler: FrameAssembler::new(peer_negotiated.peer_max_body_bytes as usize),
            pending: VecDeque::new(),
        };
        let prepared = PreparedSession {
            hub_pairing: None,
            limits: None,
            settled_hello_log: None,
            remote_pairing_generation: None,
            stream: Box::new(local_two),
            noise: local_noise,
            negotiated: local_negotiated.unwrap(),
            ours: local_hello,
            candidate,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            own_record_hello: OwnRecordHello::default(),
        };
        // Session 1's task stays parked at its barrier until the new session's
        // admission has begun, so when the manager decides whether to accept
        // session 2, session 1 still occupies its active slot.
        let mut dormant = None;
        if fail_activation {
            manager
                .link
                .fail_next_activation
                .store(true, Ordering::SeqCst);
        }
        tokio::join!(
            manager.admit_prepared(&mut active, &mut dormant, prepared),
            async {
                let _ = release_tx.send(());
            }
        );

        if fail_activation {
            assert!(active.is_none());
            assert_eq!(manager.enter_dormant_count.load(Ordering::SeqCst), 1);
            let dormant_state = dormant
                .as_ref()
                .expect("failed rotation activation must arm grace");
            assert!(Arc::ptr_eq(
                &dormant_state.demand_gate,
                rotation_gate.as_ref().unwrap()
            ));
            assert!(Arc::ptr_eq(
                &dormant_state.demand_gate,
                match &*manager.link.session.state.lock().unwrap() {
                    PeerLinkState::Dormant(gate) => gate,
                    _ => panic!("failed activation stranded a draining link"),
                }
            ));
            assert!(dormant_state.deadline > Instant::now());
            assert_eq!(manager.backoff, DIAL_BACKOFF_INITIAL);
            assert!(manager.link.admission.state.lock().unwrap().rotating);
            let gate = Arc::clone(&dormant_state.demand_gate);
            gate.demand.notify_one();
            assert!(
                matches!(
                    manager.run_dormant_turn(dormant.take().unwrap()).await,
                    DormantTransition::Remain(_)
                ),
                "failed activation must re-enter the redial loop"
            );
            manager.link.teardown_reachable_close().await;
            shutdown.cancel();
            drop(peer_wire);
            drop(store);
            std::fs::remove_dir_all(root).ok();
            return;
        }
        assert_eq!(
            active
                .as_ref()
                .map(|session| session.negotiated.peer_incarnation.as_str()),
            Some(INC_REDIAL),
            "the redialed session must replace the closed one"
        );
        assert!(
            dormant.is_none(),
            "successful retirement must not enter dormant"
        );
        // A close that makes the peer dormant arms its grace deadline first and
        // promotes the successor under it, as when the close is observed
        // before the successor; a rotation close activates the successor
        // directly.
        assert_eq!(
            manager.enter_dormant_count.load(Ordering::SeqCst),
            usize::from(close_code == SHUTDOWN_BYE)
        );
        if close_code == FED_REKEY_NEEDED_BYE {
            assert!(!manager.link.admission.state.lock().unwrap().rotating);
            assert!(!manager.link.session.is_draining());
        }
        // The first bye the peer sees on session 2 must be the one sent below,
        // not a duplicate-session refusal sent during admission.
        let session = manager
            .take_active_session(&mut active)
            .expect("session 2 is active");
        session.handle.bye(SHUTDOWN_BYE).await.unwrap();
        loop {
            let frame = peer_wire.next_frame(Duration::from_secs(30)).await;
            if let FedHeader::Bye { code, .. } = frame.header {
                assert_eq!(code, SHUTDOWN_BYE, "session 2 was refused");
                break;
            }
        }
        let _ = session.task.await;

        shutdown.cancel();
        drop(manager);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    fn active_from_driver(
        stream: BoxedSessionStream,
        noise: NoiseSession,
        negotiated: NegotiatedSession,
        params: HelloParams,
        initiator_pubkey: PublicKey,
    ) -> ActivePeerSession {
        let (driver, handle, events) =
            SessionDriver::new(stream, noise, negotiated.clone(), params);
        let candidate = SessionCandidate {
            connection_attempt_id_hex: None,
            initiator_pubkey,
        };
        ActivePeerSession {
            hub_pairing: None,
            candidate,
            handle,
            last_heard: just_heard(),
            task: close_task(driver, events),
            notices: mpsc::channel(1).1,
            carrier: CarrierKind::Tcp,
            negotiated,
        }
    }
    #[cfg(test)]
    fn close_task_from_driver(
        stream: BoxedSessionStream,
        noise: NoiseSession,
        negotiated: NegotiatedSession,
        params: HelloParams,
    ) -> tokio::task::JoinHandle<CloseReason> {
        let (driver, handle, events) = SessionDriver::new(stream, noise, negotiated, params);
        close_task_holding_handle(driver, events, handle)
    }
    #[cfg(test)]
    fn close_task<S: SessionStream + 'static>(
        driver: SessionDriver<S>,
        events: mpsc::Receiver<SessionEvent>,
    ) -> tokio::task::JoinHandle<CloseReason> {
        close_task_inner(driver, events, None)
    }
    #[cfg(test)]
    fn close_task_holding_handle<S: SessionStream + 'static>(
        driver: SessionDriver<S>,
        events: mpsc::Receiver<SessionEvent>,
        handle: SessionHandle,
    ) -> tokio::task::JoinHandle<CloseReason> {
        close_task_inner(driver, events, Some(handle))
    }
    #[cfg(test)]
    fn close_task_inner<S: SessionStream + 'static>(
        driver: SessionDriver<S>,
        mut events: mpsc::Receiver<SessionEvent>,
        keepalive_handle: Option<SessionHandle>,
    ) -> tokio::task::JoinHandle<CloseReason> {
        let driver_task = tokio::spawn(driver.run());
        tokio::spawn(async move {
            let _keepalive_handle = keepalive_handle;
            loop {
                match events.recv().await {
                    Some(SessionEvent::Closed(reason)) => {
                        driver_task.await.unwrap();
                        return reason;
                    }
                    Some(SessionEvent::Frame(_))
                    | Some(SessionEvent::CatalogFrame { .. })
                    | Some(SessionEvent::ShareFrame { .. })
                    | Some(SessionEvent::Keepalive { .. })
                    | Some(SessionEvent::RekeyDue { .. })
                    | Some(SessionEvent::SessionAssertion { .. })
                    | Some(SessionEvent::AndroidSessionSignature { .. }) => {}
                    None => {
                        driver_task.await.unwrap();
                        return CloseReason::Transport {
                            what: "session event stream ended before close".to_string(),
                        };
                    }
                }
            }
        })
    }
    #[cfg(test)]
    #[test]
    fn e_topology_higher_pubkey_dials_public_but_not_relay() {
        // The slice-E deadlock: the NAT'd device has the LOWER pubkey and the
        // public device has the HIGHER pubkey. The higher-pubkey side is NOT the
        // relay initiator (may_initiate_relay = false), yet under the reachability
        // -scoped rule (design v2.1 §5.4) it MUST still dial the peer's discovered
        // PUBLIC candidate — that is the only physically-available direct path.
        let may_initiate_relay = false; // higher pubkey = not the relay opener
        assert!(
            dial_permitted(
                DirectCandidateKind::Rendezvous(CandidateKind::Public),
                may_initiate_relay
            ),
            "higher-pubkey device must dial a discovered public candidate"
        );
        assert!(
            dial_permitted(
                DirectCandidateKind::Rendezvous(CandidateKind::Lan),
                may_initiate_relay
            ),
            "lan candidate is reachability-scoped too, not order-gated"
        );
        // Relay stays reserved for the lower-pubkey initiator: a paid pipe has
        // exactly one opener. The higher-pubkey side must NOT open one.
        assert!(
            !dial_permitted(
                DirectCandidateKind::Rendezvous(CandidateKind::Relay),
                may_initiate_relay
            ),
            "relay establishment stays gated to the lower-pubkey initiator"
        );
        // The lower-pubkey side may open relay (and everything else).
        assert!(dial_permitted(
            DirectCandidateKind::Rendezvous(CandidateKind::Relay),
            true
        ));
        // Static profile addresses are always dialable (phase-2 parity).
        assert!(dial_permitted(DirectCandidateKind::StaticProfile, false));
    }
    #[cfg(test)]
    #[tokio::test]
    async fn remote_noise_error_falls_through_to_later_valid_candidate() {
        let local = Arc::new(DeviceKeypair::generate().unwrap());
        let peer = DeviceKeypair::generate().unwrap();
        let peer_key = peer.public();
        let store =
            Arc::new(FedStore::open(&descriptor(&temp_dir("noise-fallback-store"))).unwrap());

        let garbage_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let garbage_addr = garbage_listener.local_addr().unwrap();
        let garbage_server = tokio::spawn(async move {
            let (mut stream, _) = garbage_listener.accept().await.unwrap();
            stream.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        });

        let valid_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let valid_addr = valid_listener.local_addr().unwrap();
        let local_public = local.public();
        let valid_server = tokio::spawn(async move {
            let (mut stream, _) = valid_listener.accept().await.unwrap();
            respond(&mut stream, std::sync::Arc::new(peer.clone()), &[local_public]).await.unwrap()
        });

        let candidates = vec![
            DirectCandidate {
                kind: DirectCandidateKind::Rendezvous(CandidateKind::Public),
                provenance: Some(CandidateProvenance::Observed),
                addr: Some(garbage_addr.to_string()),
                source: CandidateSource::LiveOffer,
            },
            DirectCandidate {
                kind: DirectCandidateKind::Rendezvous(CandidateKind::Public),
                provenance: Some(CandidateProvenance::Observed),
                addr: Some(valid_addr.to_string()),
                source: CandidateSource::LiveOffer,
            },
        ];
        let raw = timeout(
            Duration::from_secs(30),
            ConnectionManager::dial_candidates_with(
                local,
                Arc::clone(&store),
                peer_key,
                "noise-fallback-peer".to_string(),
                &candidates,
                (None, CancellationToken::new()),
                PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
                    peer_key,
                    Arc::new(HealthState::default()),
                    "noise-fallback-peer".to_string(),
                    DEFAULT_MAX_BODY_BYTES,
                )),
            ),
        )
        .await
        .expect("candidate plan timed out");
        assert!(raw.is_some(), "the later valid endpoint must establish");
        garbage_server.await.unwrap();
        timeout(Duration::from_secs(30), valid_server)
            .await
            .expect("the later valid endpoint was not contacted")
            .unwrap();
    }
    #[cfg(test)]
    #[test]
    fn candidate_refresh_wake_retries_without_failed_dial_backoff() {
        let refreshed = classify_dial_control(PeerControl::CandidatesRefreshed);
        assert!(matches!(
            refreshed,
            DialControlAction::Retry(PeerControl::CandidatesRefreshed)
        ));

        let tombstone = classify_dial_control(PeerControl::Tombstone);
        assert!(matches!(
            tombstone,
            DialControlAction::Retry(PeerControl::Tombstone)
        ));

        // A live cold-establish drill remains the integration boundary for measuring
        // wake-to-dial latency because ConnectionManager requires a daemon connection.
    }
    #[cfg(test)]
    #[test]
    fn dormant_candidate_filter_keeps_public_and_gates_relay_by_pubkey_order() {
        let candidates = CandidateSet {
            direct: vec![
                DirectCandidate {
                    source: CandidateSource::LiveOffer,
                    kind: DirectCandidateKind::Rendezvous(CandidateKind::Relay),
                    provenance: Some(CandidateProvenance::Observed),
                    addr: None,
                },
                DirectCandidate {
                    source: CandidateSource::LiveOffer,
                    kind: DirectCandidateKind::Rendezvous(CandidateKind::Public),
                    provenance: Some(CandidateProvenance::Observed),
                    addr: Some("203.0.113.10:7447".to_string()),
                },
            ],
        };

        // Normal establishment and dormant reconnect both consume this filtered
        // list, so a non-preferred relay initiator must never receive the relay.
        let higher_pubkey = filter_dialable_candidates(&candidates, false, None);
        assert_eq!(
            higher_pubkey
                .iter()
                .map(|candidate| candidate.kind)
                .collect::<Vec<_>>(),
            vec![DirectCandidateKind::Rendezvous(CandidateKind::Public)]
        );

        let lower_pubkey = filter_dialable_candidates(&candidates, true, None);
        assert_eq!(
            lower_pubkey
                .iter()
                .map(|candidate| candidate.kind)
                .collect::<Vec<_>>(),
            vec![
                DirectCandidateKind::Rendezvous(CandidateKind::Public),
                DirectCandidateKind::Rendezvous(CandidateKind::Relay),
            ]
        );
    }
    #[cfg(test)]
    #[test]
    fn rendezvous_candidates_accept_verified_same_lan_and_reject_other_lans() {
        let subnets = crate::rdv_control::own_private_subnets();
        let previous = subnets.send_replace(vec![fed_core::rdv::PrivateSubnet::new(
            "192.168.1.0".parse().unwrap(),
            24,
        )
        .unwrap()]);
        let candidates = ["192.168.1.20:7841", "192.168.2.20:7841"].map(|addr| Candidate {
            kind: CandidateKind::Lan,
            provenance: CandidateProvenance::SelfReported,
            addr: Some(addr.into()),
            generation: 1.into(),
            observed_at_ms: 1000.into(),
            expires_at_ms: 2000.into(),
        });
        for source in [
            CandidateSource::LiveOffer,
            CandidateSource::PersistedDiscovery,
        ] {
            let planned = rendezvous_direct_candidates(&candidates, true, source, 10, 20);
            assert_eq!(
                planned
                    .iter()
                    .filter_map(|candidate| candidate.addr.as_deref())
                    .collect::<Vec<_>>(),
                ["192.168.1.20:7841"],
                "runtime must feed its observed private subnets into the dial plan"
            );
            assert!(rendezvous_direct_candidates(&candidates, false, source, 10, 20).is_empty());
        }
        subnets.send_replace(Vec::new());
        assert!(
            rendezvous_direct_candidates(&candidates, true, CandidateSource::LiveOffer, 10, 20)
                .is_empty(),
            "withdrawn interface must no longer be dialable"
        );
        subnets.send_replace(previous);
    }
    #[cfg(test)]
    #[test]
    fn expired_rendezvous_candidate_is_excluded_from_dial_plan() {
        let now = unix_now_ms();
        let candidate = Candidate {
            kind: CandidateKind::Public,
            provenance: CandidateProvenance::Observed,
            addr: Some("8.8.8.9:7841".to_string()),
            generation: DecimalString::new("1").unwrap(),
            observed_at_ms: DecimalString::new((now + 100_000).to_string()).unwrap(),
            expires_at_ms: DecimalString::new((now + 110_000).to_string()).unwrap(),
        };
        let planned = rendezvous_direct_candidates(
            &[candidate],
            true,
            CandidateSource::LiveOffer,
            now.saturating_sub(20_000),
            now,
        );
        assert!(planned.is_empty());
    }
    #[cfg(test)]
    #[test]
    fn live_candidate_clock_rollback_does_not_extend_ttl() {
        let (root, shared) = catalog_test_shared("live-clock-rollback", vec![]);
        let manager = registry_test_manager(shared);
        let receipt = tokio::time::Instant::now();
        let offer = LiveOffer {
            candidate: Candidate {
                kind: CandidateKind::Public,
                provenance: CandidateProvenance::Observed,
                addr: Some("8.8.8.10:7841".into()),
                generation: DecimalString::new("1").unwrap(),
                observed_at_ms: DecimalString::new("1000").unwrap(),
                expires_at_ms: DecimalString::new("2000").unwrap(),
            },
            received_at: receipt,
        };
        let set = CandidateSet::refresh_with_clocks(
            &manager.runtime.shared,
            manager.peer(),
            std::slice::from_ref(&offer),
            500,
            receipt + Duration::from_millis(2000),
        );
        assert!(
            manager.dialable_candidates(&set).is_empty(),
            "wall-clock rollback must not extend a live TTL"
        );
        assert!(
            !candidate_is_fresh(&offer.candidate, 1000, 500),
            "future persisted receipt anchors must fail closed"
        );
        manager.runtime.shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn live_offer_expiry_survives_repeated_candidate_refreshes() {
        let (root, shared) = catalog_test_shared("live-offer-expiry", vec![]);
        let mut manager = registry_test_manager(shared);
        let candidate = Candidate {
            kind: CandidateKind::Public,
            provenance: CandidateProvenance::Observed,
            addr: Some("8.8.8.10:7841".to_string()),
            generation: DecimalString::new("1").unwrap(),
            observed_at_ms: DecimalString::new("1000").unwrap(),
            expires_at_ms: DecimalString::new("1040").unwrap(),
        };
        let mut active = None;
        let mut dormant = None;
        manager
            .apply_control(
                PeerControl::LiveCandidates(vec![candidate]),
                &mut active,
                &mut dormant,
            )
            .await;

        let received_at = manager.live_offers[0].received_at;
        let received_at_ms = unix_now_ms();
        let first_refresh = CandidateSet::refresh_with_clocks(
            &manager.runtime.shared,
            manager.peer(),
            &manager.live_offers,
            received_at_ms,
            received_at,
        );
        assert_eq!(manager.dialable_candidates(&first_refresh).len(), 1);

        let second_refresh = CandidateSet::refresh_with_clocks(
            &manager.runtime.shared,
            manager.peer(),
            &manager.live_offers,
            received_at_ms + 41,
            received_at + Duration::from_millis(41),
        );
        assert!(manager.dialable_candidates(&second_refresh).is_empty());

        manager.runtime.shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn relay_candidate_without_addr_survives_plan_and_order_gate() {
        let now = unix_now_ms();
        let candidate = Candidate {
            kind: CandidateKind::Relay,
            provenance: CandidateProvenance::Observed,
            addr: None,
            generation: DecimalString::new("1").unwrap(),
            observed_at_ms: DecimalString::new("1700000000000").unwrap(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        };
        let planned =
            rendezvous_direct_candidates(&[candidate], true, CandidateSource::LiveOffer, now, now);
        assert_eq!(planned.len(), 1);
        assert_eq!(
            planned[0].kind,
            DirectCandidateKind::Rendezvous(CandidateKind::Relay)
        );
        assert!(planned[0].addr.is_none());
        assert!(dial_permitted(planned[0].kind, true));
        assert!(!dial_permitted(planned[0].kind, false));
    }
    #[cfg(test)]
    #[test]
    fn double_dial_arbitration_picks_one_survivor_on_both_ends() {
        // Under the reachability-scoped rule both sides may dial each other's
        // public candidates, so simultaneous completion is MORE likely than under
        // the old sole-initiator gate. The no-flap safety property is owned by
        // handshake-time arbitration: for a genuine double-dial each dialer minted
        // a distinct attempt-id, so the lower attempt-id wins DETERMINISTICALLY and
        // both ends converge on the SAME physical session.
        let laptop = PublicKey::try_from_bytes([0x99; 32]).unwrap();
        let box_key = PublicKey::try_from_bytes([0x68; 32]).unwrap();
        let a_laptop = "0000000000000000000000000000000a".to_string();
        let a_box = "0000000000000000000000000000000b".to_string(); // a_laptop < a_box

        // Laptop's view: active = the session laptop initiated; prepared = the one
        // box initiated to laptop.
        let laptop_active = SessionCandidate {
            connection_attempt_id_hex: Some(a_laptop.clone()),
            initiator_pubkey: laptop,
        };
        let box_to_laptop = SessionCandidate {
            connection_attempt_id_hex: Some(a_box.clone()),
            initiator_pubkey: box_key,
        };
        // Box's view: active = the session box initiated; prepared = laptop's.
        let box_active = SessionCandidate {
            connection_attempt_id_hex: Some(a_box),
            initiator_pubkey: box_key,
        };
        let laptop_to_box = SessionCandidate {
            connection_attempt_id_hex: Some(a_laptop),
            initiator_pubkey: laptop,
        };

        // Laptop keeps its own (First); box keeps the prepared laptop-initiated one
        // (Second). Both ends therefore retain the SAME physical session (the one
        // laptop initiated, lower attempt-id) — exactly one survivor, zero flap.
        assert_eq!(
            choose_session_winner(&laptop_active, &box_to_laptop).unwrap(),
            SessionWinner::First
        );
        assert_eq!(
            choose_session_winner(&box_active, &laptop_to_box).unwrap(),
            SessionWinner::Second
        );
    }
    #[cfg(test)]
    #[test]
    fn close_classification_keeps_dormant_fail_loud_separate() {
        assert_eq!(
            classify_close(
                &CloseReason::LocalBye {
                    code: SHUTDOWN_BYE.to_string()
                },
                CarrierKind::Tcp,
            ),
            SessionCloseClass::Graceful
        );
        assert_eq!(
            classify_close(
                &CloseReason::PeerBye {
                    code: "fed_duplicate_session".to_string()
                },
                CarrierKind::Tcp,
            ),
            SessionCloseClass::Partition
        );
        assert_eq!(
            classify_close(&CloseReason::Stale, CarrierKind::Tcp),
            SessionCloseClass::Partition
        );
        assert_eq!(
            classify_close(
                &CloseReason::Transport {
                    what: "io reset".to_string()
                },
                CarrierKind::RelayWs,
            ),
            SessionCloseClass::Partition
        );
        assert_eq!(
            classify_close(
                &CloseReason::TransportClosed { code: Some(4010) },
                CarrierKind::RelayWs,
            ),
            SessionCloseClass::Partition
        );
        for code in [None, Some(1000), Some(4001), Some(4008)] {
            assert_eq!(
                classify_close(&CloseReason::TransportClosed { code }, CarrierKind::RelayWs),
                SessionCloseClass::Partition,
                "relay close code {code:?} must fail closed"
            );
        }
        assert_eq!(
            classify_close(
                &CloseReason::TransportClosed { code: Some(4000) },
                CarrierKind::RelayWs,
            ),
            SessionCloseClass::Dormant
        );
        assert!(
            std::panic::catch_unwind(|| classify_close(
                &CloseReason::TransportClosed { code: Some(4000) },
                CarrierKind::Tcp,
            ))
            .is_err(),
            "a forged TCP close code 4000 must fail loud"
        );
    }
    #[cfg(test)]
    #[test]
    fn local_receiver_overload_is_explicit_but_keeps_unknown_outcomes() {
        for carrier in [CarrierKind::Tcp, CarrierKind::RelayWs] {
            let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::WARN);
            let _current = log.start();
            assert_eq!(
                classify_close(
                    &CloseReason::LocalOverload {
                        queue: "session_events",
                    },
                    carrier,
                ),
                SessionCloseClass::Partition,
            );
            let records = log.records();
            assert_eq!(records.len(), 1, "{records:?}");
            assert_eq!(records[0].target, "runtime");
            assert!(
                records[0].message.contains("local receiver overload")
                    && records[0].message.contains("session_events"),
                "{records:?}"
            );
        }
    }
    #[cfg(test)]
    fn negotiated_for_incarnation(incarnation: &str) -> NegotiatedSession {
        NegotiatedSession {
            peer_max_subscriptions: Some(16),
            version: 1,
            peer_max_body_bytes: 16 * 1024 * 1024,
            peer_max_in_flight: 64,
            peer_keepalive_interval_ms: 1_000,
            peer_incarnation: incarnation.to_string(),
            peer_ledger_epoch: "peer-ledger-epoch".to_string(),
            peer_features: vec![FEATURE_EFFECTS_V1.to_string()],
            peer_offered_features: vec![FEATURE_EFFECTS_V1.to_string()],
            peer_connection_attempt_id: None,
            peer_announcement: HelloAnnouncement::default(),
            peer_session_kind: Default::default(),
            peer_bridge_id: None,
            quantum_safe: false,
            peer_app_version: None,
        }
    }
    #[cfg(test)]
    #[test]
    fn remote_endpoint_displays_direction_and_relay() {
        let address = "192.168.1.44:52311".parse().unwrap();
        assert_eq!(
            RemoteEndpoint::Inbound(address).to_string(),
            "from 192.168.1.44:52311"
        );
        assert_eq!(
            RemoteEndpoint::Outbound(address).to_string(),
            "to 192.168.1.44:52311"
        );
        assert_eq!(RemoteEndpoint::Relay.to_string(), "via relay");
        assert_eq!(RemoteEndpoint::Unknown.to_string(), "from unknown");
    }
    #[cfg(test)]
    #[test]
    fn settled_features_lists_v2_only_alongside_v1() {
        let with = |features: &[&str]| {
            let mut negotiated = negotiated_for_incarnation(INC_B);
            negotiated.peer_features = features.iter().map(|f| (*f).to_string()).collect();
            settled_features(&negotiated)
        };
        assert_eq!(
            with(&[FEATURE_MGMT_V1, FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]),
            vec![FEATURE_MGMT_V1, FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]
        );
        assert_eq!(with(&[FEATURE_EFFECTS_V1]), vec![FEATURE_EFFECTS_V1]);
        // v2 without v1 is not negotiated, so the log must not claim it.
        assert_eq!(with(&[FEATURE_EFFECTS_V2]), Vec::<&str>::new());
        // A negotiated subscribe-v1 is listed; it always comes with mgmt-v1.
        let subscribe = fed_core::session::FEATURE_SUBSCRIBE_V1;
        assert_eq!(
            with(&[FEATURE_MGMT_V1, FEATURE_EFFECTS_V1, subscribe]),
            vec![FEATURE_MGMT_V1, FEATURE_EFFECTS_V1, subscribe]
        );
        assert_eq!(with(&[subscribe]), Vec::<&str>::new());
        // So is a negotiated framed-calls-v1, which also needs mgmt-v1.
        let framed = fed_core::session::FEATURE_FRAMED_CALLS_V1;
        assert_eq!(
            with(&[FEATURE_MGMT_V1, subscribe, framed]),
            vec![FEATURE_MGMT_V1, subscribe, framed]
        );
        assert_eq!(with(&[framed]), Vec::<&str>::new());
        // A negotiated on-behalf-v1 is listed; like the others it needs mgmt-v1.
        let on_behalf = fed_core::session::FEATURE_ON_BEHALF_V1;
        assert_eq!(
            with(&[FEATURE_MGMT_V1, on_behalf]),
            vec![FEATURE_MGMT_V1, on_behalf]
        );
        assert_eq!(with(&[on_behalf]), Vec::<&str>::new());
        // A negotiated leaf bridge is listed, so the hello line shows it.
        let leaf_bridge = fed_core::session::FEATURE_LEAF_BRIDGE_V1;
        assert_eq!(
            with(&[FEATURE_MGMT_V1, leaf_bridge]),
            vec![FEATURE_MGMT_V1, leaf_bridge]
        );
    }
    /// The hello log line has dropped a newly added feature three times
    /// (framed calls, leaf bridges, remote pairing), because `settled_features`
    /// is a hand-kept list. With every feature a computer session can
    /// negotiate offered by the peer, each one must appear in the line.
    #[cfg(test)]
    #[test]
    fn settled_features_names_every_negotiable_computer_feature() {
        let mut negotiable: Vec<&str> = fed_core::session::SUPPORTED_FEATURES.to_vec();
        // These are offered conditionally (daemon capabilities, session kind),
        // so they sit outside `SUPPORTED_FEATURES`.
        for feature in [
            fed_core::session::FEATURE_ON_BEHALF_V1,
            fed_core::session::FEATURE_LEAF_BRIDGE_V1,
            fed_core::session::FEATURE_CALL_ORIGIN_V1,
            fed_core::remote_pair::FEATURE,
        ] {
            if !negotiable.contains(&feature) {
                negotiable.push(feature);
            }
        }
        let mut negotiated = negotiated_for_incarnation(INC_B);
        negotiated.peer_features = negotiable.iter().map(|f| (*f).to_string()).collect();
        let settled = settled_features(&negotiated);
        for feature in negotiable {
            assert!(
                settled.contains(&feature),
                "{feature} is negotiated but missing from the hello log line"
            );
        }
    }
    #[cfg(test)]
    #[test]
    fn hello_log_shows_settled_and_both_offered_feature_lists() {
        let mut peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        peer.name = "hello-offer-diagnostic".into();
        let mut ours = params("local", INC_B, &[FEATURE_MGMT_V1, FEATURE_EFFECTS_V1], 1_000);
        ours.connection_attempt_id = Some("local-attempt".into());
        let mut negotiated = negotiated_for_incarnation(INC_B);
        negotiated.peer_features = ours.features.clone();
        negotiated.peer_offered_features = vec![
            FEATURE_MGMT_V1.into(),
            FEATURE_EFFECTS_V1.into(),
            fed_core::session::FEATURE_ON_BEHALF_V1.into(),
            "deferred-v1".into(),
            "future-\u{200b}feature\n".into(),
        ];
        negotiated.peer_app_version =
            Some(fed_core::app_version::AppVersion::new("1.1", "553").unwrap());
        let endpoint = RemoteEndpoint::Outbound("192.168.1.33:7841".parse().unwrap());
        let mark = crate::rdv_control::install_test_logger();
        log_settled_hello(&peer, &negotiated, &ours, &endpoint, 12);
        let matching: Vec<_> = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|r| r.message.contains(&peer.name))
            .collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0].level, tracing::Level::INFO);
        assert_eq!(matching[0].target, "runtime");
        assert_eq!(matching[0].message, format!(
            "the hello with a peer settled the features of the session peer_id={} name=hello-offer-diagnostic features=\"mgmt-v1, effects-v1\" address=\"to 192.168.1.33:7841\" attempt_id=local-attempt is_quantum_safe=false hello_ms=12 app_version=1.1 app_build_version=553 offered_features={:?} peer_offered_features={:?}",
            peer.public_key.fingerprint(),
            r#"["mgmt-v1", "effects-v1"]"#,
            r#"["mgmt-v1", "effects-v1", "on-behalf-v1", "deferred-v1", "future-feature"]"#,
        ));

        ours.features = [
            FEATURE_MGMT_V1,
            FEATURE_EFFECTS_V1,
            fed_core::session::FEATURE_ON_BEHALF_V1,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        negotiated.peer_features = ours.features.clone();
        negotiated.peer_offered_features = ours.features.clone();
        negotiated.peer_app_version = None;
        let mark = crate::rdv_control::install_test_logger();
        log_settled_hello(&peer, &negotiated, &ours, &endpoint, 12);
        let line = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .find(|r| r.message.contains(&peer.name))
            .unwrap();
        assert!(line.message.contains(
            r#" features="mgmt-v1, effects-v1, on-behalf-v1" "#
        ), "{}", line.message);
        assert!(!line.message.contains("app_"), "{}", line.message);
    }
    #[cfg(test)]
    fn outbound_catalog(generation: u64) -> OutboundFrame {
        OutboundFrame {
            header_json: catalog_header(generation),
            body: Vec::new(),
        }
    }
    #[cfg(test)]
    async fn wait_for_parked(gate: &DormantDemandGate, expected: usize) {
        timeout(Duration::from_secs(30), async {
            loop {
                if gate.parked_len() == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("parked demand count did not reach expected value");
    }
