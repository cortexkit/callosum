
// Included in runtime's unit tests so the fixture drives the real manager and
// admission machinery without exposing test-only runtime APIs to consumers.
#[cfg(test)]
mod relay_manager_progress {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    const HANG_GUARD: Duration = Duration::from_secs(30);

    struct WirePeer {
        stream: BoxedSessionStream,
        noise: NoiseSession,
        records: RecordReader,
        assembler: FrameAssembler,
        pending: VecDeque<FedFrame>,
    }

    impl WirePeer {
        async fn closed(&mut self) {
            let mut plain = Vec::new();
            let received = timeout(
                HANG_GUARD,
                self.records
                    .recv_chunk(&mut self.noise, &mut self.stream, &mut plain),
            )
            .await
            .expect("in-flight hello socket was not closed");
            assert!(
                received.is_err(),
                "refused or cancelled leg received another record"
            );
        }

        async fn frame(&mut self) -> FedFrame {
            timeout(HANG_GUARD, async {
                loop {
                    if let Some(frame) = self.pending.pop_front() {
                        return frame;
                    }
                    let mut plain = Vec::new();
                    self.records
                        .recv_chunk(&mut self.noise, &mut self.stream, &mut plain)
                        .await
                        .unwrap();
                    self.pending.extend(self.assembler.feed(&plain).unwrap());
                }
            })
            .await
            .expect("peer frame did not arrive before the hang guard while a leg was stalled")
        }

        async fn call(&mut self, seq: u64, mutating: bool) -> EffectRef {
            let effect = EffectRef {
                incarnation: INC_B.to_string(),
                seq,
            };
            let header = call_header(
                INC_B,
                seq,
                "remote",
                Some(&CallSurface::Tool),
                Some(mutating),
                None,
                30_000,
            );
            let frame = encode_frame(
                &header,
                &call_body(if mutating { "mutate" } else { "read" }),
            )
            .unwrap();
            self.noise.send_all(&mut self.stream, &frame).await.unwrap();
            effect
        }
    }

    struct ActiveFixture {
        root: PathBuf,
        shared: Arc<Shared>,
        peer_key: Arc<DeviceKeypair>,
        admission: Arc<PeerAdmission>,
        accepted_tx: mpsc::Sender<AcceptedConnection>,
        control_tx: mpsc::Sender<PeerControl>,
    }

    async fn connect_peer(fixture: &ActiveFixture) -> WirePeer {
        connect_peer_with_attempt(fixture, None).await
    }

    /// Connect as the peer, offering `attempt` as the connection attempt id
    /// that duplicate-session arbitration compares.
    async fn connect_peer_with_attempt(fixture: &ActiveFixture, attempt: Option<&str>) -> WirePeer {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let remote = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut noise = initiate(
                &mut stream,
                Arc::new(fixture.peer_key.clone()),
                fixture.shared.keypair.public(),
            )
            .await
            .unwrap();
            let mut ours = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
            ours.connection_attempt_id = attempt.map(str::to_string);
            let negotiated = timeout(HANG_GUARD, exchange_hello(&mut stream, &mut noise, &ours))
                .await
                .expect("accepted TCP hello waited for the pending relay dial")
                .unwrap();
            WirePeer {
                stream: Box::new(stream),
                noise,
                records: RecordReader::new(),
                assembler: FrameAssembler::new(negotiated.peer_max_body_bytes as usize),
                pending: VecDeque::new(),
            }
        };
        let local = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let noise = respond(
                &mut stream,
                fixture.shared.keypair.clone(),
                &[fixture.peer_key.public()],
            )
            .await
            .unwrap();
            fixture
                .accepted_tx
                .send(RawConnection::accepted_tcp(
                    Box::new(stream),
                    noise,
                    RemoteEndpoint::Unknown,
                    TEST_HUB_ATTEMPT,
                ))
                .await
                .unwrap();
        };
        tokio::join!(remote, local).0
    }

    struct PendingRelay {
        address: SocketAddr,
        opened: mpsc::Receiver<()>,
        closed: mpsc::Receiver<()>,
        task: tokio::task::JoinHandle<()>,
    }

    impl PendingRelay {
        async fn new() -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let (tx, opened) = mpsc::channel(8);
            let (closed_tx, closed) = mpsc::channel(8);
            let task = tokio::spawn(async move {
                let mut sockets = tokio::task::JoinSet::new();
                loop {
                    // Join finished socket tasks as they end, so a panic in
                    // one (a failed WebSocket accept, an unexpected client
                    // message) ends this task with the same panic and the
                    // waiting test fails with that message at once.
                    let stream = tokio::select! {
                        accepted = listener.accept() => accepted.unwrap().0,
                        Some(joined) = sockets.join_next() => {
                            if let Err(error) = joined {
                                if error.is_panic() {
                                    std::panic::resume_unwind(error.into_panic());
                                }
                            }
                            continue;
                        }
                    };
                    let tx = tx.clone();
                    let closed_tx = closed_tx.clone();
                    sockets.spawn(async move {
                        let mut ws = accept_async(stream).await.unwrap();
                        let challenge = fed_core::rdv::RelayChallenge {
                            challenge_id: "01JCHALLENGE000000000000001".to_string(),
                            nonce: "66".repeat(32),
                            server_eph_x25519_pubkey: DeviceKeypair::generate()
                                .unwrap()
                                .public()
                                .to_hex(),
                            expires_at_ms: DecimalString::from(4_102_444_800_000_u64),
                        };
                        ws.send(Message::Text(
                            serde_json::to_string(&fed_core::rdv::ServerMessage::RelayChallenge(
                                challenge,
                            ))
                            .unwrap()
                            .into(),
                        ))
                        .await
                        .unwrap();
                        let hello = ws.next().await.unwrap().unwrap();
                        assert!(hello.to_text().unwrap().contains("relay_hello"));
                        // Receiving relay_hello (the client's proof of possession)
                        // is the barrier: the real client has opened
                        // its leg and cannot finish until this server sends ready.
                        tx.send(()).await.unwrap();
                        while ws.next().await.is_some_and(|message| message.is_ok()) {}
                        let _ = closed_tx.send(()).await;
                    });
                }
            });
            Self {
                address,
                opened,
                closed,
                task,
            }
        }

        fn ticket(&self, peer: PublicKey, pipe: &str) -> RelayGrantTicket {
            let mut ticket = dormant_relay_ticket(peer);
            crate::rdv_relay::edit_relay_ticket_for_test(&mut ticket, |base, _, grant| {
                *base = format!("ws://{}", self.address);
                grant.pipe_id = pipe.to_string();
                grant.relay_url = format!("ws://{}/v1/pipe/{pipe}", self.address);
                grant.pipe_token = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    b"test-token",
                );
                grant.expires_at_ms = DecimalString::from(4_102_444_800_000_u64);
            });
            ticket
        }

        async fn closed(&mut self) {
            Self::next_event(
                &mut self.closed,
                &mut self.task,
                "cancelled relay leg stayed open",
            )
            .await;
        }

        async fn opened(&mut self) {
            Self::next_event(
                &mut self.opened,
                &mut self.task,
                "second relay grant did not open while the first leg was pending",
            )
            .await;
        }

        /// Wait for one relay-server event. If the server task ends instead,
        /// re-raise its panic here rather than wait out the hang guard and
        /// blame the code under test.
        async fn next_event(
            events: &mut mpsc::Receiver<()>,
            task: &mut tokio::task::JoinHandle<()>,
            awaited: &str,
        ) {
            let ended = timeout(HANG_GUARD, async {
                tokio::select! {
                    biased;
                    ended = &mut *task => Some(ended),
                    received = events.recv() => match received {
                        Some(()) => None,
                        // Every sender is gone, so the server task has ended.
                        None => Some((&mut *task).await),
                    },
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{awaited}"));
            match ended {
                None => {}
                Some(Err(error)) if error.is_panic() => {
                    std::panic::resume_unwind(error.into_panic())
                }
                Some(ended) => panic!("relay server stopped: {ended:?}"),
            }
        }
    }

    impl Drop for PendingRelay {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// A panic in the relay server's own socket handling must fail the test
    /// waiting on the server with that panic, instead of surfacing after the
    /// hang guard as a message that blames the connection manager.
    #[tokio::test]
    async fn relay_server_panic_fails_the_waiting_test_with_its_own_message() {
        use futures_util::FutureExt;
        let mut relay = PendingRelay::new().await;
        // Closing without a WebSocket handshake makes the server's accept
        // fail, and the server unwraps that failure.
        drop(TcpStream::connect(relay.address).await.unwrap());
        let failure = std::panic::AssertUnwindSafe(relay.opened())
            .catch_unwind()
            .await
            .expect_err("the relay server's panic must fail the wait");
        let message = failure
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| failure.downcast_ref::<&str>().map(|text| text.to_string()))
            .unwrap_or_default();
        assert!(
            message.contains("Result::unwrap()"),
            "the wait failed with something other than the server's panic: {message}"
        );
    }

    fn idle_fixture() -> (ActiveFixture, ConnectionManager) {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx,
            control_tx,
        } = dormant_relay_test_manager("active-relay-progress");
        shared
            .store
            .roster_commit(
                peer_key.public(),
                RosterEntry::local(LocalTrust::Verified, 1),
            )
            .unwrap();
        let mut peer = peer_for_tombstone_test(peer_key.public());
        peer.expose = vec![
            ExposeEntry::Tool {
                module: "remote".into(),
                tool: "read".into(),
            },
            ExposeEntry::Tool {
                module: "remote".into(),
                tool: "mutate".into(),
            },
        ];
        manager.runtime.peer = Arc::new(peer);
        manager.link.admission.state.lock().unwrap().static_expose =
            manager.peer().expose.clone().into();
        let mut module = sender_local_module(
            "remote".to_string(),
            vec!["read".to_string(), "mutate".to_string()],
            vec![],
        );
        module.tools[1].execution_mode = WireExecutionMode::Mutating;
        shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(LocalCatalog {
                outbound_projection_revision: None,
                phone_declarations: Default::default(),
                operation_metadata: Default::default(),
                drain_offers: None,
            sharing: Default::default(),
                generation: 1,
                modules: vec![module],
            }.with_test_registrations()))));
        shared.dispatch.enable_scripted_target_pins();
        shared
            .dispatch
            .set_scripted_outcome(crate::forwarder::DispatchOutcome::Response { body: b"{\"served\":true}".to_vec(), binary: false });
        let fixture = ActiveFixture {
            root,
            shared,
            peer_key: Arc::new(peer_key),
            accepted_tx,
            control_tx,
            admission: Arc::clone(&manager.runtime.admission),
        };
        (fixture, manager)
    }

    async fn active_fixture() -> (ActiveFixture, WirePeer, tokio::task::JoinHandle<()>) {
        let (fixture, manager) = idle_fixture();
        let task = tokio::spawn(manager.run());
        let mut wire = connect_peer(&fixture).await;
        assert!(
            matches!(wire.frame().await.header, FedHeader::Catalog { .. }),
            "catalog proves first activation and its startup barrier completed"
        );
        (fixture, wire, task)
    }

    async fn grant(fixture: &ActiveFixture, relay: &PendingRelay, pipe: &str) {
        let mut ticket = relay.ticket(fixture.peer_key.public(), pipe);
        capture_relay_attempt_receipt(&fixture.shared.store, &mut ticket);
        fixture
            .control_tx
            .send(PeerControl::RelayGrant(Box::new(ticket)))
            .await
            .unwrap();
    }

    /// Read frames until a bye arrives and return its code, or `None` when the
    /// transport ends without one.
    async fn next_bye(wire: &mut WirePeer) -> Option<String> {
        timeout(HANG_GUARD, async {
            loop {
                if let Some(frame) = wire.pending.pop_front() {
                    if let FedHeader::Bye { code, .. } = frame.header {
                        return Some(code);
                    }
                    continue;
                }
                let mut plain = Vec::new();
                wire.records
                    .recv_chunk(&mut wire.noise, &mut wire.stream, &mut plain)
                    .await
                    .ok()?;
                wire.pending.extend(wire.assembler.feed(&plain).ok()?);
            }
        })
        .await
        .expect("the session neither sent a bye nor closed")
    }

    /// A session that loses duplicate arbitration is closed gracefully: its
    /// peer must read the duplicate-session bye, not a bare transport close.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn incumbent_losing_duplicate_arbitration_receives_its_bye() {
        let (fixture, manager) = idle_fixture();
        let task = tokio::spawn(manager.run());
        let mut incumbent =
            connect_peer_with_attempt(&fixture, Some("0000000000000000000000000000000b")).await;
        assert!(
            matches!(incumbent.frame().await.header, FedHeader::Catalog { .. }),
            "catalog proves the incumbent was activated"
        );
        // The lower attempt id wins, so the incumbent is the loser.
        let _challenger =
            connect_peer_with_attempt(&fixture, Some("0000000000000000000000000000000a")).await;
        assert_eq!(
            next_bye(&mut incumbent).await.as_deref(),
            Some(DUPLICATE_SESSION_BYE),
            "the replaced incumbent must be told why it was closed"
        );
        finish(fixture, task).await;
    }

    /// Local shutdown is a graceful close: the active peer must read the
    /// shutdown bye before the transport ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_delivers_its_bye_to_the_active_peer() {
        let (fixture, mut wire, task) = active_fixture().await;
        fixture.shared.shutdown.cancel();
        assert_eq!(
            next_bye(&mut wire).await.as_deref(),
            Some(SHUTDOWN_BYE),
            "shutdown must reach the peer as its bye"
        );
        finish(fixture, task).await;
    }

    async fn finish(fixture: ActiveFixture, task: tokio::task::JoinHandle<()>) {
        fixture.shared.shutdown.cancel();
        timeout(HANG_GUARD, task)
            .await
            .expect("shutdown waited for relay setup")
            .unwrap();
        std::fs::remove_dir_all(fixture.root).ok();
    }

    async fn unanswered_hello(fixture: &ActiveFixture, relay: bool) -> WirePeer {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer_key = Arc::clone(&fixture.peer_key);
        let listener = Arc::new(listener);
        let remote_listener = Arc::clone(&listener);
        let local_key = Arc::clone(&fixture.shared.keypair);
        let remote = tokio::spawn(async move {
            let stream: BoxedSessionStream = if relay {
                let (stream, _) = remote_listener.accept().await.unwrap();
                let mut ws = accept_async(stream).await.unwrap();
                ws.send(Message::Text(
                    serde_json::to_string(&fed_core::rdv::ServerMessage::RelayChallenge(
                        fed_core::rdv::RelayChallenge {
                            challenge_id: "01JCHALLENGE000000000000001".into(),
                            nonce: "66".repeat(32),
                            server_eph_x25519_pubkey: DeviceKeypair::generate()
                                .unwrap()
                                .public()
                                .to_hex(),
                            expires_at_ms: DecimalString::from(4_102_444_800_000_u64),
                        },
                    ))
                    .unwrap()
                    .into(),
                ))
                .await
                .unwrap();
                assert!(ws
                    .next()
                    .await
                    .unwrap()
                    .unwrap()
                    .to_text()
                    .unwrap()
                    .contains("relay_hello"));
                ws.send(Message::Text(
                    serde_json::to_string(&fed_core::rdv::ServerMessage::RelayReady(
                        fed_core::rdv::RelayReady {
                            server_seq: Some(DecimalString::from(2)),
                        },
                    ))
                    .unwrap()
                    .into(),
                ))
                .await
                .unwrap();
                Box::new(fed_core::transport::WsCarrier::new(ws))
            } else {
                Box::new(TcpStream::connect(address).await.unwrap())
            };
            let mut stream = stream;
            let noise = initiate(&mut stream, std::sync::Arc::new(peer_key.clone()), local_key.public())
                .await
                .unwrap();
            WirePeer {
                stream,
                noise,
                records: RecordReader::new(),
                assembler: FrameAssembler::new(16 * 1024 * 1024),
                pending: VecDeque::new(),
            }
        });
        if relay {
            let mut ticket = dormant_relay_ticket(fixture.peer_key.public());
            crate::rdv_relay::edit_relay_ticket_for_test(&mut ticket, |base, _, grant| {
                *base = format!("ws://{address}");
                grant.relay_url = format!("ws://{address}/v1/pipe/{}", grant.pipe_id);
                grant.pipe_token = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    b"test-token",
                );
                grant.expires_at_ms = DecimalString::from(4_102_444_800_000_u64);
            });
            capture_relay_attempt_receipt(&fixture.shared.store, &mut ticket);
            fixture
                .control_tx
                .send(PeerControl::RelayGrant(Box::new(ticket)))
                .await
                .unwrap();
        } else {
            let (mut stream, _) = listener.accept().await.unwrap();
            let noise = respond(
                &mut stream,
                fixture.shared.keypair.clone(),
                &[fixture.peer_key.public()],
            )
            .await
            .unwrap();
            fixture
                .accepted_tx
                .send(RawConnection::accepted_tcp(
                    Box::new(stream),
                    noise,
                    RemoteEndpoint::Unknown,
                    TEST_HUB_ATTEMPT,
                ))
                .await
                .unwrap();
        }
        timeout(HANG_GUARD, remote)
            .await
            .expect("stalled leg never reached hello")
            .unwrap()
    }

    async fn stalled_hello(fixture: &ActiveFixture, relay: bool) -> WirePeer {
        let mut wire = unanswered_hello(fixture, relay).await;
        // Reading the manager's hello proves that Noise, the ceremony
        // capture and the local announcement finished. Withhold the reply
        // while exercising other events, rather than guessing with a sleep.
        assert!(matches!(wire.frame().await.header, FedHeader::Hello { .. }));
        wire
    }

    async fn assert_hello_progress(relay: bool, control: bool) {
        let (fixture, mut active, task) = active_fixture().await;
        let stalled = stalled_hello(&fixture, relay).await;
        if control {
            fixture
                .control_tx
                .send(PeerControl::SnapshotWithdrawn)
                .await
                .unwrap();
            timeout(HANG_GUARD, async {
                loop {
                    if let FedHeader::Bye { code, .. } = active.frame().await.header {
                        assert_eq!(code, SNAPSHOT_ABSENT_BYE);
                        break;
                    }
                }
            })
            .await
            .expect("stalled hello blocked the removal control");
        } else {
            let mut contender = connect_peer(&fixture).await;
            assert!(matches!(contender.frame().await.header,
                FedHeader::Bye { ref code, .. } if code == DUPLICATE_SESSION_BYE));
        }
        drop(stalled);
        finish(fixture, task).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepted_hello_does_not_block_accepted_arbitration() {
        assert_hello_progress(false, false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepted_hello_does_not_block_control() {
        assert_hello_progress(false, true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_hello_does_not_block_accepted_arbitration() {
        assert_hello_progress(true, false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_hello_does_not_block_control() {
        assert_hello_progress(true, true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hello_preparations_share_a_four_leg_bound() {
        let (fixture, _active, task) = active_fixture().await;
        let mut stalled = Vec::new();
        for relay in [true, false, false, false] {
            stalled.push(stalled_hello(&fixture, relay).await);
        }
        let mut excess = unanswered_hello(&fixture, false).await;
        excess.closed().await;
        finish(fixture, task).await;
        for wire in &mut stalled {
            wire.closed().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_removal_and_revocation_cancel_inflight_hellos() {
        for relay in [false, true] {
            for terminal in ["shutdown", "removal", "revocation"] {
                let (fixture, _active, task) = active_fixture().await;
                let mut stalled = stalled_hello(&fixture, relay).await;
                match terminal {
                    "shutdown" => fixture.shared.shutdown.cancel(),
                    "removal" => fixture
                        .control_tx
                        .send(PeerControl::SnapshotWithdrawn)
                        .await
                        .unwrap(),
                    "revocation" => {
                        fixture.admission.close_tombstone_admission();
                        fixture
                            .control_tx
                            .send(PeerControl::Tombstone)
                            .await
                            .unwrap();
                    }
                    _ => unreachable!(),
                }
                stalled.closed().await;
                finish(fixture, task).await;
            }
        }

        // Keep the manager alive during this check; otherwise, dropping its tracked
        // preparation tasks could make cancellation seem successful even if shutdown
        // was never called.
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx,
            control_tx,
        } = dormant_relay_test_manager("terminal-control-preparation");
        let fixture = ActiveFixture {
            root,
            shared,
            peer_key: Arc::new(peer_key),
            accepted_tx,
            control_tx,
            admission: Arc::clone(&manager.runtime.admission),
        };
        let mut stalled = unanswered_hello(&fixture, false).await;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        manager.set_before_hello_wait(entered_tx, release_rx);
        let RawConnection { stream, noise, .. } = manager.runtime.accepted_rx.recv().await.unwrap();
        manager.start_preparation(RawConnection {
            hub_attempt: TEST_HUB_ATTEMPT,
            stream,
            noise,
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        });
        timeout(HANG_GUARD, entered_rx)
            .await
            .expect("hello preparation did not reach its hold point")
            .unwrap();
        manager.cancel_preparations().await;
        stalled.closed().await;
        let _ = release_tx.send(());
        fixture.shared.shutdown.cancel();
        std::fs::remove_dir_all(fixture.root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partition_cancels_inflight_hello() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx,
            control_tx,
        } = dormant_relay_test_manager("partition-hello");
        let fixture = ActiveFixture {
            root,
            shared,
            peer_key: Arc::new(peer_key),
            accepted_tx,
            control_tx,
            admission: Arc::clone(&manager.runtime.admission),
        };
        let mut wire = unanswered_hello(&fixture, false).await;
        let RawConnection { stream, noise, .. } = manager.runtime.accepted_rx.recv().await.unwrap();
        manager.start_preparation(RawConnection {
            hub_attempt: TEST_HUB_ATTEMPT,
            stream,
            noise,
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        });
        assert!(matches!(wire.frame().await.header, FedHeader::Hello { .. }));
        manager.partition_dormant("reconnect grace elapsed").await;
        wire.closed().await;
        assert!(manager.preparations.is_empty());
        assert!(fixture.admission.pure_facts().is_none());
        fixture.shared.shutdown.cancel();
        std::fs::remove_dir_all(fixture.root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepared_hello_rechecks_durable_tombstone() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx,
            control_tx,
        } = dormant_relay_test_manager("prepared-tombstone");
        let fixture = ActiveFixture {
            root,
            shared,
            peer_key: Arc::new(peer_key),
            accepted_tx,
            control_tx,
            admission: Arc::clone(&manager.runtime.admission),
        };
        let mut wire = unanswered_hello(&fixture, false).await;
        let RawConnection { stream, noise, .. } = manager.runtime.accepted_rx.recv().await.unwrap();
        manager.start_preparation(RawConnection {
            hub_attempt: TEST_HUB_ATTEMPT,
            stream,
            noise,
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        });
        let ours = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
        let (joined, hello) = timeout(HANG_GUARD, async {
            tokio::join!(
                manager.preparations.join_next_with_id(),
                exchange_hello(&mut wire.stream, &mut wire.noise, &ours)
            )
        })
        .await
        .unwrap();
        hello.unwrap();
        let prepared = manager.finish_preparation(joined.unwrap()).unwrap();
        // Simulate a revocation written to the store after hello completes but
        // before the manager arbitrates. Only the store row is written; the
        // in-memory revocation signal that would cancel the preparation task is
        // not raised, so this proves the manager re-reads the store itself.
        fixture
            .shared
            .store
            .rdv_append_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: fixture.peer_key.public().to_hex(),
                enrollment_id: "enrollment".into(),
                generation: DecimalString::from(1_u64),
                supersession_generation: None,
                issued_at_ms: DecimalString::from(1_u64),
            })
            .unwrap();
        assert!(!fixture.admission.is_tombstoned());
        let mut active = None;
        let mut dormant = None;
        manager
            .admit_prepared(&mut active, &mut dormant, prepared)
            .await;
        assert!(
            active.is_none(),
            "durably revoked prepared session activated"
        );
        assert!(matches!(wire.frame().await.header,
            FedHeader::Bye { ref code, .. } if code == RECIPIENT_TOMBSTONED_BYE));
        assert!(fixture.admission.pure_facts().is_none());
        fixture.shared.shutdown.cancel();
        std::fs::remove_dir_all(fixture.root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outbound_hello_does_not_block_accepted_activation() {
        let (fixture, mut manager) = idle_fixture();
        let preparation_count = Arc::clone(&manager.test_preparation_count);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        manager.runtime.peer = Arc::new(Peer {
            address: Some(listener.local_addr().unwrap().to_string()),
            ..(*manager.runtime.peer).clone()
        });
        let task = tokio::spawn(manager.run());
        let (mut stream, _) = timeout(HANG_GUARD, listener.accept()).await.unwrap().unwrap();
        let noise = respond(
            &mut stream,
            Arc::new(fixture.peer_key.clone()),
            &[fixture.shared.keypair.public()],
        )
        .await
        .unwrap();
        let mut stalled = WirePeer {
            stream: Box::new(stream),
            noise,
            records: RecordReader::new(),
            assembler: FrameAssembler::new(16 * 1024 * 1024),
            pending: VecDeque::new(),
        };
        // The dialing side sends nothing before it has read our hello, so its
        // pending preparation is what shows that it waits for one.
        timeout(HANG_GUARD, async {
            while preparation_count.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the dialed connection never reached its hello exchange");
        let mut accepted = connect_peer(&fixture).await;
        assert!(matches!(
            accepted.frame().await.header,
            FedHeader::Catalog { .. }
        ));
        assert_eq!(
            preparation_count.load(Ordering::SeqCst),
            1,
            "the dialed hello ended before the accepted session was active"
        );
        finish(fixture, task).await;
        stalled.closed().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepted_hello_does_not_block_outbound_activation() {
        let (fixture, mut manager) = idle_fixture();
        let preparation_count = Arc::clone(&manager.test_preparation_count);
        let mut stalled = unanswered_hello(&fixture, false).await;
        let RawConnection { stream, noise, .. } = manager.runtime.accepted_rx.recv().await.unwrap();
        manager.start_preparation(RawConnection {
            hub_attempt: TEST_HUB_ATTEMPT,
            stream,
            noise,
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        });
        assert_eq!(preparation_count.load(Ordering::SeqCst), 1);
        assert!(matches!(
            stalled.frame().await.header,
            FedHeader::Hello { .. }
        ));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        manager.runtime.peer = Arc::new(Peer {
            address: Some(listener.local_addr().unwrap().to_string()),
            ..(*manager.runtime.peer).clone()
        });
        let task = tokio::spawn(manager.run());
        let (mut stream, _) = timeout(HANG_GUARD, listener.accept())
            .await
            .expect("pending accepted hello suppressed outbound dialing")
            .unwrap();
        // The ten-second hello deadline can remove the accepted preparation.
        // Eventual dialing after that deadline is not concurrent progress.
        assert_eq!(
            preparation_count.load(Ordering::SeqCst),
            1,
            "pending accepted hello suppressed outbound dialing: preparation cleared before accept"
        );
        let mut noise = respond(
            &mut stream,
            Arc::new(fixture.peer_key.clone()),
            &[fixture.shared.keypair.public()],
        )
        .await
        .unwrap();
        let ours = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
        let negotiated = timeout(HANG_GUARD, exchange_hello(&mut stream, &mut noise, &ours))
            .await
            .unwrap()
            .unwrap();
        let mut outbound = WirePeer {
            stream: Box::new(stream),
            noise,
            records: RecordReader::new(),
            assembler: FrameAssembler::new(negotiated.peer_max_body_bytes as usize),
            pending: VecDeque::new(),
        };
        assert!(matches!(
            outbound.frame().await.header,
            FedHeader::Catalog { .. }
        ));
        finish(fixture, task).await;
        stalled.closed().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dormant_hello_does_not_block_accepted_promotion() {
        let (fixture, mut manager) = idle_fixture();
        let dormant = dormant_relay_state(&manager, Instant::now() + Duration::from_secs(10));
        let task = tokio::spawn(async move {
            let mut dormant = dormant;
            loop {
                match manager.run_dormant_turn(dormant).await {
                    DormantTransition::Remain(next) => dormant = next,
                    DormantTransition::Promoted(active) => return (manager, active),
                    _ => panic!("dormant hello failed to promote"),
                }
            }
        });
        let mut stalled = stalled_hello(&fixture, true).await;
        let mut accepted = connect_peer(&fixture).await;
        assert!(matches!(
            accepted.frame().await.header,
            FedHeader::Catalog { .. }
        ));
        let (manager, active) = timeout(HANG_GUARD, task).await.unwrap().unwrap();
        fixture.shared.shutdown.cancel();
        manager.close_active_for_shutdown(Some(active), None).await;
        stalled.closed().await;
        std::fs::remove_dir_all(fixture.root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_dials_are_single_flight_bounded_and_cancelled_on_shutdown() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            ..
        } = dormant_relay_test_manager("relay-dial-bounds");
        let mut relay = PendingRelay::new().await;
        for pipe in ["01ARZ3NDEKTSV4RRFFQ69G5FAV", "01ARZ3NDEKTSV4RRFFQ69G5FAW"] {
            let mut ticket = relay.ticket(peer_key.public(), pipe);
            capture_relay_attempt_receipt(&shared.store, &mut ticket);
            manager.start_relay_dial(ticket).await;
            relay.opened().await;
        }
        for pipe in ["01ARZ3NDEKTSV4RRFFQ69G5FAV", "01ARZ3NDEKTSV4RRFFQ69G5FAX"] {
            let mut ticket = relay.ticket(peer_key.public(), pipe);
            capture_relay_attempt_receipt(&shared.store, &mut ticket);
            manager.start_relay_dial(ticket).await;
        }
        assert_eq!(manager.relay_pipes.len(), 2);
        // The start of a dial is recorded in the background, so that a slow
        // disk doesn't delay the connection.
        let started = |rows: &[crate::store::RelayAttemptRow]| {
            rows.iter()
                .filter(|row| row.local_dial_started_at_ms.is_some())
                .count()
        };
        let rows = timeout(HANG_GUARD, async {
            loop {
                let rows = shared.store.rdv_relay_attempts().unwrap();
                if started(&rows) >= 2 {
                    break rows;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(started(&rows), 2);
        assert!(rows
            .iter()
            .any(|row| row.failure_class.as_deref()
                == Some("pipe already has an in-flight redemption")));
        assert!(rows
            .iter()
            .any(|row| row.failure_class.as_deref()
                == Some("per-peer pending relay dial limit reached")));
        shared.shutdown.cancel();
        timeout(HANG_GUARD, manager.cancel_pending_connections()).await.unwrap();
        relay.closed().await;
        relay.closed().await;
        assert!(manager.relay_dials.is_empty());
        assert!(manager.relay_pipes.is_empty());
        assert_eq!(
            shared
                .store
                .rdv_relay_attempts()
                .unwrap()
                .iter()
                .filter(|row| row.failure_class.as_deref() == Some("cancelled"))
                .count(),
            2
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn active_peer_removal_and_revocation_cancel_pending_relay() {
        for revoked in [false, true] {
            let (fixture, mut wire, task) = active_fixture().await;
            let mut relay = PendingRelay::new().await;
            grant(&fixture, &relay, "01ARZ3NDEKTSV4RRFFQ69G5FAV").await;
            relay.opened().await;
            let command = if revoked {
                fixture.admission.close_tombstone_admission();
                PeerControl::Tombstone
            } else {
                PeerControl::SnapshotWithdrawn
            };
            fixture.control_tx.send(command).await.unwrap();
            relay.closed().await;
            timeout(HANG_GUARD, async {
                loop {
                    if let FedHeader::Bye { code, .. } = wire.frame().await.header {
                        assert_eq!(
                            code,
                            if revoked {
                                RECIPIENT_TOMBSTONED_BYE
                            } else {
                                SNAPSHOT_ABSENT_BYE
                            }
                        );
                        break;
                    }
                }
            })
            .await
            .expect("active peer did not receive the removal or revocation bye");
            fixture.shared.shutdown.cancel();
            timeout(HANG_GUARD, task)
                .await
                .expect("shutdown waited for relay setup")
                .unwrap();
            let rows = fixture.shared.store.rdv_relay_attempts().unwrap();
            assert_eq!(rows[0].failure_class.as_deref(), Some("cancelled"));
            assert!(fixture.admission.pure_facts().is_none());
            std::fs::remove_dir_all(fixture.root).ok();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_pure_and_mutating_calls_survive_pending_relay() {
        let (fixture, mut wire, task) = active_fixture().await;
        let mut relay = PendingRelay::new().await;
        grant(&fixture, &relay, "01ARZ3NDEKTSV4RRFFQ69G5FAV").await;
        relay.opened().await;
        for (seq, mutating) in [(1, false), (2, true)] {
            let effect = wire.call(seq, mutating).await;
            timeout(HANG_GUARD, async {
                loop {
                    let frame = wire.frame().await;
                    if let FedHeader::CallFrame {
                        effect: got,
                        kind: k,
                        ..
                    } = frame.header
                    {
                        assert_eq!(got, effect);
                        assert_eq!(
                            k,
                            CallFrameKind::Response,
                            "pending relay must not fence live call admission"
                        );
                        assert_eq!(frame.body, b"{\"served\":true}");
                        break;
                    }
                }
            })
            .await
            .expect("pending relay blocked a live call response");
        }
        assert_eq!(fixture.shared.dispatch.dispatched_calls(), 2);
        assert!(matches!(
            fixture.shared.store.ledger_lookup(
                &fixture.peer_key.public().fingerprint(),
                &EffectRef {
                    incarnation: INC_B.to_string(),
                    seq: 2
                }
            ),
            Ok(LedgerAnswer::Recorded { .. })
        ));
        // Closing the fixture relay makes cleanup independent of whether the
        // manager can observe shutdown during redemption.
        drop(relay);
        finish(fixture, task).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepted_hello_and_arbitration_survive_pending_relay() {
        let (fixture, _wire, task) = active_fixture().await;
        let mut relay = PendingRelay::new().await;
        grant(&fixture, &relay, "01ARZ3NDEKTSV4RRFFQ69G5FAV").await;
        relay.opened().await;
        let mut contender = connect_peer(&fixture).await;
        assert!(
            matches!(contender.frame().await.header,
            FedHeader::Bye { ref code, .. } if code == DUPLICATE_SESSION_BYE),
            "same-initiator contender must lose ordinary duplicate arbitration"
        );
        finish(fixture, task).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn second_grant_dials_before_pending_relay_finishes() {
        let (fixture, _wire, task) = active_fixture().await;
        let mut relay = PendingRelay::new().await;
        grant(&fixture, &relay, "01ARZ3NDEKTSV4RRFFQ69G5FAV").await;
        relay.opened().await;
        grant(&fixture, &relay, "01ARZ3NDEKTSV4RRFFQ69G5FAW").await;
        relay.opened().await;
        // Stage stamps are written by background blocking tasks, so the second
        // open can be observed before its pipe-open stamp lands. Wait for the
        // stamps rather than reading the rows once.
        let attempts = timeout(HANG_GUARD, async {
            loop {
                let attempts = fixture.shared.store.rdv_relay_attempts().unwrap();
                if attempts.len() == 2
                    && attempts
                        .iter()
                        .all(|row| row.local_pipe_open_at_ms.is_some())
                {
                    return attempts;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("both relay attempts must record their pipe-open stamps");
        assert_eq!(attempts.len(), 2);
        // PendingRelay withholds RelayReady until shutdown, so the second open proves
        // it started while the first dial was still stalled; event order, not elapsed
        // time, establishes the progress property.
        for row in attempts {
            assert!(row.local_dial_started_at_ms.is_some());
            assert!(row.receipt_to_dial_monotonic_ms.is_some());
            assert!(row.local_pipe_open_at_ms.is_some());
            assert!(row.local_relay_ready_at_ms.is_none());
        }
        finish(fixture, task).await;
    }

    /// This machine's own key record, read from a scripted vault, and what a
    /// change to it does to live sessions: a computer peer's session rotates
    /// (fed-wire §3.5) so the successor's hello carries the new record; a
    /// phone's is left alone; a re-read of the same record changes nothing.
    mod own_record_rotation {
        use super::*;

        /// A stand-in for the vault's management surface. A key it does not
        /// hold is answered as the vault answers one: a status with no
        /// version and `last_error_code: not_found`, then a `not_found`
        /// refusal for the public key. While `transfer_failure` is set, every
        /// transfer-key call fails with it instead, as an unreachable vault
        /// route does.
        #[derive(Default)]
        struct Vault {
            msgsig: StdMutex<Option<(String, u64)>>,
            transfer: StdMutex<Option<(String, u64)>>,
            epoch_wrap: StdMutex<Option<(String, u64)>>,
            fleet_record: StdMutex<Option<(String, u64)>>,
            transfer_failure: StdMutex<Option<String>>,
        }

        impl Vault {
            fn serving(msgsig: (&str, u64)) -> Self {
                let vault = Self::default();
                *vault.msgsig.lock().unwrap() = Some((msgsig.0.to_string(), msgsig.1));
                vault
            }

            fn set_transfer(&self, transfer: Option<(&str, u64)>) {
                *self.transfer.lock().unwrap() =
                    transfer.map(|(public, version)| (public.to_string(), version));
            }
        }

        #[async_trait::async_trait]
        impl crate::subc::LocalManagementCall for Vault {
            async fn call_management(
                &self,
                module_id: &str,
                body: Vec<u8>,
                _deadline: Duration,
            ) -> Result<Vec<u8>, String> {
                assert_eq!(module_id, crate::subc::VAULT_MODULE_ID);
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let credential_id = request["params"]["credential_id"].as_str().unwrap();
                let key = match credential_id {
                    crate::subc::MSGSIG_CREDENTIAL_ID => self.msgsig.lock().unwrap().clone(),
                    crate::subc::VAULT_TRANSFER_CREDENTIAL_ID => {
                        if let Some(reason) = self.transfer_failure.lock().unwrap().clone() {
                            return Err(reason);
                        }
                        self.transfer.lock().unwrap().clone()
                    }
                    crate::subc::FLEET_EPOCH_WRAP_CREDENTIAL_ID => {
                        self.epoch_wrap.lock().unwrap().clone()
                    }
                    crate::subc::FLEET_RECORD_CREDENTIAL_ID => {
                        self.fleet_record.lock().unwrap().clone()
                    }
                    crate::subc::BUS_SEAL_CREDENTIAL_ID => None,
                    other => panic!("unexpected credential {other}"),
                };
                let result = match (request["method"].as_str().unwrap(), key) {
                    ("credential.status", Some((_, version))) => serde_json::json!({
                        "ready": true,
                        "last_error_code": null,
                        "lease_held": true,
                        "credential_id": credential_id,
                        "record_version": version,
                        "stale_pending": false,
                    }),
                    ("credential.status", None) => serde_json::json!({
                        "ready": false,
                        "last_error_code": "not_found",
                        "lease_held": true,
                    }),
                    ("credential.public_key", Some((public, _))) => serde_json::json!({
                        "public_key_hex": public,
                        "key_id": "k1",
                        "algorithm": "test",
                    }),
                    ("credential.public_key", None) => serde_json::json!({
                        "error": { "code": "not_found", "class": "permanent" },
                    }),
                    (other, _) => panic!("unexpected vault method {other}"),
                };
                Ok(serde_json::to_vec(&serde_json::json!({ "result": result })).unwrap())
            }
        }

        fn record(keys: &[(&str, &str, u64)]) -> KeyRecord {
            KeyRecord::new(keys.iter().map(|(kind, public, version)| {
                (
                    kind.to_string(),
                    fed_core::frame::VersionedKey::new(*public, *version),
                )
            }))
            .unwrap()
        }

        /// Dial the manager as its peer, as `connect_peer` does, and return
        /// the key record the manager's hello announced.
        async fn connect(fixture: &ActiveFixture) -> (WirePeer, Option<KeyRecord>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let remote = async {
                let mut stream = TcpStream::connect(address).await.unwrap();
                let mut noise = initiate(
                    &mut stream,
                    Arc::new(fixture.peer_key.clone()),
                    fixture.shared.keypair.public(),
                )
                .await
                .unwrap();
                let ours = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
                let negotiated = timeout(HANG_GUARD, exchange_hello(&mut stream, &mut noise, &ours))
                    .await
                    .expect("the manager never answered our hello")
                    .unwrap();
                let wire = WirePeer {
                    stream: Box::new(stream),
                    noise,
                    records: RecordReader::new(),
                    assembler: FrameAssembler::new(negotiated.peer_max_body_bytes as usize),
                    pending: VecDeque::new(),
                };
                (wire, negotiated.peer_announcement.key_record)
            };
            let local = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                // As the listener does: the greeting is refused if this
                // pairing changes after the handshake began.
                let hub_attempt = fixture
                    .shared
                    .store
                    .hub_hello_attempt(fixture.peer_key.public())
                    .unwrap();
                let noise = respond(
                    &mut stream,
                    fixture.shared.keypair.clone(),
                    &[fixture.peer_key.public()],
                )
                .await
                .unwrap();
                fixture
                    .accepted_tx
                    .send(RawConnection::accepted_tcp(
                        Box::new(stream),
                        noise,
                        RemoteEndpoint::Unknown,
                        hub_attempt,
                    ))
                    .await
                    .unwrap();
            };
            tokio::join!(remote, local).0
        }

        /// The next frame other than a keepalive.
        async fn next_frame(wire: &mut WirePeer) -> FedFrame {
            loop {
                let frame = wire.frame().await;
                if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                    return frame;
                }
            }
        }

        /// The manager running with one established session to a peer of
        /// `class`, its own record read from `vault` by a source wired to
        /// rotate sessions as production wires it.
        struct Live {
            fixture: ActiveFixture,
            source: Arc<VaultOwnKeyRecord>,
            wire: WirePeer,
            announced: Option<KeyRecord>,
            task: tokio::task::JoinHandle<()>,
        }

        async fn live_session(class: DeviceClass, vault: &Vault) -> Live {
            live_session_after_vault_read(class, vault, false).await
        }

        async fn live_session_after_vault_read(
            class: DeviceClass,
            vault: &Vault,
            omit_msgsig: bool,
        ) -> Live {
            let (mut fixture, mut manager) = idle_fixture();
            let entry = fixture
                .shared
                .store
                .roster_entry(fixture.peer_key.public())
                .unwrap()
                .unwrap();
            crate::store::roster_cli_set_class(
                &fixture.root.join("store.db"),
                fixture.peer_key.public(),
                entry.roster_version,
                None,
                class.as_str(),
            )
            .unwrap();
            let entry = fixture
                .shared
                .store
                .roster_entry(fixture.peer_key.public())
                .unwrap()
                .unwrap();
            assert_eq!(entry.device_class, Some(class));
            let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
                Arc::clone(&fixture.shared.store),
                fixture.peer_key.public(),
                Arc::clone(&fixture.shared.health),
                manager.peer().name.clone(),
                DEFAULT_MAX_BODY_BYTES,
            );
            admission.publish_roster_entry(entry);
            admission.state.lock().unwrap().static_expose =
                manager.peer().expose.clone().into();
            manager.runtime.admission = Arc::clone(&admission);
            manager.link = PeerLink::new(&manager.runtime);
            fixture.admission = admission;
            let source = Arc::new(VaultOwnKeyRecord::rotating(Arc::clone(
                fixture.shared.health.own_record_sessions(),
            )));
            fixture
                .shared
                .health
                .set_own_key_record_source(Arc::clone(&source) as Arc<dyn OwnKeyRecordSource>);
            source.refresh(vault).await;
            if omit_msgsig {
                *vault.msgsig.lock().unwrap() = None;
                source.refresh(vault).await;
            }
            let task = tokio::spawn(manager.run());
            let (mut wire, announced) = connect(&fixture).await;
            assert!(
                matches!(next_frame(&mut wire).await.header, FedHeader::Catalog { .. }),
                "catalog proves the session finished activating"
            );
            Live {
                fixture,
                source,
                wire,
                announced,
                task,
            }
        }

        /// How long a session that should not rotate is watched for a bye. An
        /// idle session that does rotate sends its bye within milliseconds.
        const NO_ROTATION_WINDOW: Duration = Duration::from_secs(2);

        #[tokio::test]
        async fn a_returning_key_rotates_a_session_started_while_it_was_omitted() {
            let vault = Vault::serving(("abcd", 7));
            let mut live = live_session_after_vault_read(DeviceClass::Computer, &vault, true).await;
            assert_eq!(live.announced, None);

            *vault.msgsig.lock().unwrap() = Some(("abcd".to_string(), 7));
            live.source.refresh(&vault).await;
            let frame = timeout(HANG_GUARD, next_frame(&mut live.wire))
                .await
                .expect("the omitted key did not rotate this session");
            assert!(matches!(frame.header, FedHeader::Bye { code, .. } if code == FED_REKEY_NEEDED_BYE));

            let (_, announced) = connect(&live.fixture).await;
            assert_eq!(announced, Some(record(&[(MSGSIG_KIND, "abcd", 7)])));
            finish(live.fixture, live.task).await;
        }

        /// The vault gains a transfer key while a computer peer's session is
        /// up: the session rotates (this side answered the peer's dial, so
        /// its bye is `fed_rekey_needed`), and the hello of the session the
        /// peer dials next announces the new key.
        #[tokio::test]
        async fn own_record_change_rotates_a_computer_session_and_the_successor_hello_carries_it() {
            let vault = Vault::serving(("abcd", 7));
            let mut live = live_session(DeviceClass::Computer, &vault).await;
            assert_eq!(
                live.announced,
                Some(record(&[(MSGSIG_KIND, "abcd", 7)])),
                "a transfer key the vault does not hold is not announced"
            );

            vault.set_transfer(Some(("0011", 3)));
            live.source.refresh(&vault).await;
            match next_frame(&mut live.wire).await.header {
                FedHeader::Bye { code, .. } => assert_eq!(code, FED_REKEY_NEEDED_BYE),
                other => panic!("expected the rotation bye, got {other:?}"),
            }

            let (mut successor, announced) = connect(&live.fixture).await;
            assert_eq!(
                announced,
                Some(record(&[
                    (MSGSIG_KIND, "abcd", 7),
                    (VAULT_TRANSFER_KIND, "0011", 3)
                ])),
                "the successor's hello carries the changed record"
            );
            assert!(matches!(
                next_frame(&mut successor).await.header,
                FedHeader::Catalog { .. }
            ));
            finish(live.fixture, live.task).await;
        }

        #[tokio::test]
        async fn fleet_key_changes_rotate_computers_and_reannounce_each_kind() {
            for kind in [FLEET_EPOCH_WRAP_KIND, FLEET_RECORD_KIND] {
                let vault = Vault::serving(("abcd", 7));
                let mut live = live_session(DeviceClass::Computer, &vault).await;
                assert_eq!(live.announced, Some(record(&[(MSGSIG_KIND, "abcd", 7)])));
                let key = if kind == FLEET_EPOCH_WRAP_KIND {
                    &vault.epoch_wrap
                } else {
                    &vault.fleet_record
                };
                for (public, version) in [("0011", 3), ("2233", 4)] {
                    *key.lock().unwrap() = Some((public.into(), version));
                    live.source.refresh(&vault).await;
                    match next_frame(&mut live.wire).await.header {
                        FedHeader::Bye { code, .. } => assert_eq!(code, FED_REKEY_NEEDED_BYE),
                        other => panic!("expected rotation for {kind}, got {other:?}"),
                    }
                    let (mut successor, announced) = connect(&live.fixture).await;
                    assert_eq!(
                        announced,
                        Some(record(&[(MSGSIG_KIND, "abcd", 7), (kind, public, version)]))
                    );
                    assert!(matches!(
                        next_frame(&mut successor).await.header,
                        FedHeader::Catalog { .. }
                    ));
                    live.wire = successor;
                }
                finish(live.fixture, live.task).await;
            }
        }

        /// A periodic re-read that finds the same record is not a change: no
        /// generation is spent and the session is not rotated.
        #[tokio::test]
        async fn unchanged_own_record_reread_rotates_nothing() {
            let vault = Vault::serving(("abcd", 7));
            vault.set_transfer(Some(("0011", 3)));
            let mut live = live_session(DeviceClass::Computer, &vault).await;
            let sessions = Arc::clone(live.fixture.shared.health.own_record_sessions());
            let generation = sessions.generation();

            live.source.refresh(&vault).await;
            live.source.refresh(&vault).await;
            assert_eq!(sessions.generation(), generation, "a same-record re-read is a change");
            assert!(
                timeout(NO_ROTATION_WINDOW, next_frame(&mut live.wire))
                    .await
                    .is_err(),
                "the session sent a frame after a same-record re-read"
            );
            assert!(!live.fixture.admission.is_rotating());
            finish(live.fixture, live.task).await;
        }

        /// Phones don't use these keys, so a change does not rotate a phone's
        /// session, even though the change itself is registered.
        #[tokio::test]
        async fn own_record_change_leaves_a_phone_session_alone() {
            let vault = Vault::serving(("abcd", 7));
            let mut live = live_session(DeviceClass::Phone, &vault).await;
            let sessions = Arc::clone(live.fixture.shared.health.own_record_sessions());
            let generation = sessions.generation();

            vault.set_transfer(Some(("0011", 3)));
            live.source.refresh(&vault).await;
            assert_eq!(sessions.generation(), generation + 1, "the change was seen");
            assert!(
                timeout(NO_ROTATION_WINDOW, next_frame(&mut live.wire))
                    .await
                    .is_err(),
                "the phone's session sent a frame after the record changed"
            );
            assert!(!live.fixture.admission.is_rotating());
            finish(live.fixture, live.task).await;
        }

        /// A peer keeps a stored key when a later hello omits its kind, so
        /// the msgsig read failing (as during a vault restart) gives the
        /// peer nothing to correct: the record drops the kind, the log says
        /// so, and no session rotates. The kind coming back with the same
        /// key and version is not new either.
        #[tokio::test]
        async fn a_kind_dropping_out_and_returning_unchanged_rotates_nothing() {
            const MSGSIG_VERSION: u64 = 5_310_781;
            const TRANSFER_VERSION: u64 = 5_310_782;
            let mark = crate::rdv_control::install_test_logger();
            let vault = Vault::serving(("abcd", MSGSIG_VERSION));
            vault.set_transfer(Some(("0011", TRANSFER_VERSION)));
            let mut live = live_session(DeviceClass::Computer, &vault).await;
            let both = record(&[
                (MSGSIG_KIND, "abcd", MSGSIG_VERSION),
                (VAULT_TRANSFER_KIND, "0011", TRANSFER_VERSION),
            ]);
            assert_eq!(live.announced, Some(both.clone()));
            let sessions = Arc::clone(live.fixture.shared.health.own_record_sessions());
            let generation = sessions.generation();

            *vault.msgsig.lock().unwrap() = None;
            live.source.refresh(&vault).await;
            assert_eq!(
                live.source.current(),
                Some(record(&[(VAULT_TRANSFER_KIND, "0011", TRANSFER_VERSION)])),
                "the failed msgsig read dropped the kind"
            );
            *vault.msgsig.lock().unwrap() = Some(("abcd".to_string(), MSGSIG_VERSION));
            live.source.refresh(&vault).await;
            assert_eq!(live.source.current(), Some(both));

            assert_eq!(
                sessions.generation(),
                generation,
                "a dropped or returning kind was taken for a new key"
            );
            assert!(
                timeout(NO_ROTATION_WINDOW, next_frame(&mut live.wire))
                    .await
                    .is_err(),
                "the session sent a frame after a kind dropped out and came back"
            );
            assert!(!live.fixture.admission.is_rotating());
            // The log still records both changes to the announced set.
            let announcing: Vec<String> = crate::rdv_control::test_records_since(mark)
                .into_iter()
                .map(|record| record.message)
                .filter(|message| {
                    message.starts_with("announcing key records ")
                        && message.contains(&TRANSFER_VERSION.to_string())
                })
                .collect();
            assert_eq!(
                announcing,
                vec![
                    format!(
                        "announcing key records detail=\"{MSGSIG_KIND} v{MSGSIG_VERSION}, \
                         {VAULT_TRANSFER_KIND} v{TRANSFER_VERSION}\""
                    ),
                    format!("announcing key records detail=\"{VAULT_TRANSFER_KIND} v{TRANSFER_VERSION}\""),
                    format!(
                        "announcing key records detail=\"{MSGSIG_KIND} v{MSGSIG_VERSION}, \
                         {VAULT_TRANSFER_KIND} v{TRANSFER_VERSION}\""
                    ),
                ],
            );
            finish(live.fixture, live.task).await;
        }

        /// Each change to the announced set is logged once at INFO, naming
        /// kinds and versions only; a same-record re-read logs nothing.
        #[tokio::test]
        async fn announced_record_changes_are_logged_without_key_bytes() {
            // The log sink is process-wide, so match only lines carrying this
            // test's own version numbers and key bytes.
            const MSGSIG_VERSION: u64 = 5_310_771;
            const TRANSFER_VERSION: u64 = 5_310_772;
            const MSGSIG_PUBLIC: &str = "a1b2c3d4e5f60718";
            const TRANSFER_PUBLIC: &str = "f9e8d7c6b5a49382";
            let mark = crate::rdv_control::install_test_logger();
            let source = VaultOwnKeyRecord::default();
            let vault = Vault::serving((MSGSIG_PUBLIC, MSGSIG_VERSION));
            source.refresh(&vault).await;
            source.refresh(&vault).await;
            vault.set_transfer(Some((TRANSFER_PUBLIC, TRANSFER_VERSION)));
            source.refresh(&vault).await;
            source.refresh(&vault).await;

            let records = crate::rdv_control::test_records_since(mark);
            let ours: Vec<&str> = records
                .iter()
                .map(|record| record.message.as_str())
                .filter(|message| message.contains(&MSGSIG_VERSION.to_string()))
                .collect();
            let announcing: Vec<&str> = ours
                .iter()
                .copied()
                .filter(|message| message.starts_with("announcing key records "))
                .collect();
            assert_eq!(
                announcing,
                vec![
                    format!("announcing key records detail=\"{MSGSIG_KIND} v{MSGSIG_VERSION}\""),
                    format!(
                        "announcing key records detail=\"{MSGSIG_KIND} v{MSGSIG_VERSION}, \
                         {VAULT_TRANSFER_KIND} v{TRANSFER_VERSION}\""
                    ),
                ],
                "{ours:?}"
            );
            assert!(
                records.iter().all(|record| !record.message.contains(MSGSIG_PUBLIC)
                    && !record.message.contains(TRANSFER_PUBLIC)),
                "a log line carries key bytes"
            );
        }

        /// A transfer-key read that fails is warned about once per reason and
        /// then stays quiet while it repeats; a transfer key the vault does not
        /// hold is the normal state and is not a failure at all.
        #[tokio::test]
        async fn transfer_key_read_failure_warns_once_and_a_missing_key_is_silent() {
            const FAILURE: &str = "vault route lost 5310773";
            let log = fed_base::test_log::CapturedLog::up_to(tracing::Level::DEBUG);
            let _capture = log.start();
            let source = VaultOwnKeyRecord::default();
            let vault = Vault::serving(("abcd", 7));
            let transfer_failure = || source.last_transfer_failure.lock().unwrap().clone();

            source.refresh(&vault).await;
            assert_eq!(transfer_failure(), None, "a missing key was taken for a failure");

            *vault.transfer_failure.lock().unwrap() = Some(FAILURE.to_string());
            source.refresh(&vault).await;
            source.refresh(&vault).await;
            assert!(transfer_failure().is_some_and(|reason| reason.contains(FAILURE)));
            assert_eq!(
                source.current(),
                Some(record(&[(MSGSIG_KIND, "abcd", 7)])),
                "a failed transfer read leaves the msgsig key announced"
            );

            *vault.transfer_failure.lock().unwrap() = None;
            source.refresh(&vault).await;
            assert_eq!(transfer_failure(), None);

            assert!(!log.text().contains(FAILURE), "the vault's own text is in the log");
            let warnings: Vec<String> = log
                .records()
                .into_iter()
                .filter(|record| record.level == tracing::Level::WARN)
                .map(|record| record.message)
                .filter(|message| message.contains("not announcing one of this machine's keys"))
                .collect();
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains(VAULT_TRANSFER_KIND), "{warnings:?}");
        }
    }
}
