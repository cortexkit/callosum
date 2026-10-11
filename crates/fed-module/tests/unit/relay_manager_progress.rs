// Included in runtime's unit tests so the fixture drives the real manager and
// admission machinery without exposing test-only runtime APIs to consumers.
mod relay_manager_progress {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    const PROMPT: Duration = Duration::from_secs(2);

    struct WirePeer {
        stream: TcpStream,
        noise: NoiseSession,
        records: RecordReader,
        assembler: FrameAssembler,
        pending: VecDeque<FedFrame>,
    }

    impl WirePeer {
        async fn frame(&mut self) -> FedFrame {
            timeout(PROMPT, async {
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
            .expect("peer frame did not arrive promptly while relay_ready was withheld")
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
        peer_key: DeviceKeypair,
        admission: Arc<PeerAdmission>,
        accepted_tx: mpsc::Sender<(BoxedSessionStream, NoiseSession)>,
        control_tx: mpsc::Sender<PeerControl>,
    }

    async fn connect_peer(fixture: &ActiveFixture) -> WirePeer {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let remote = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut noise = initiate(
                &mut stream,
                &fixture.peer_key,
                fixture.shared.keypair.public(),
            )
            .await
            .unwrap();
            let ours = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
            let negotiated = timeout(PROMPT, exchange_hello(&mut stream, &mut noise, &ours))
                .await
                .expect("accepted TCP hello waited for the pending relay dial")
                .unwrap();
            WirePeer {
                stream,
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
                &fixture.shared.keypair,
                &[fixture.peer_key.public()],
            )
            .await
            .unwrap();
            fixture
                .accepted_tx
                .send((Box::new(stream), noise))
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
                    let (stream, _) = listener.accept().await.unwrap();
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
            ticket.relay_base_url = format!("ws://{}", self.address);
            ticket.grant.pipe_id = pipe.to_string();
            ticket.grant.relay_url = format!("ws://{}/v1/pipe/{pipe}", self.address);
            ticket.grant.pipe_token = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                b"test-token",
            );
            ticket.grant.expires_at_ms = DecimalString::from(4_102_444_800_000_u64);
            ticket
        }

        async fn closed(&mut self) {
            timeout(PROMPT, self.closed.recv())
                .await
                .expect("cancelled relay leg stayed open")
                .expect("relay server stopped");
        }

        async fn opened(&mut self) {
            timeout(PROMPT, self.opened.recv())
                .await
                .expect("second relay grant waited for the first dial's setup deadline")
                .expect("relay server stopped");
        }
    }

    impl Drop for PendingRelay {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn active_fixture() -> (ActiveFixture, WirePeer, tokio::task::JoinHandle<()>) {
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
                generation: 1,
                modules: vec![module],
            }))));
        shared
            .dispatch
            .set_scripted_outcome(crate::forwarder::DispatchOutcome::Response(
                b"{\"served\":true}".to_vec(),
            ));
        let fixture = ActiveFixture {
            root,
            shared,
            peer_key,
            accepted_tx,
            control_tx,
            admission: Arc::clone(&manager.runtime.admission),
        };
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

    async fn finish(fixture: ActiveFixture, task: tokio::task::JoinHandle<()>) {
        fixture.shared.shutdown.cancel();
        timeout(PROMPT, task)
            .await
            .expect("shutdown waited for relay setup")
            .unwrap();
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
        let rows = shared.store.rdv_relay_attempts().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(
            rows.iter()
                .filter(|row| row.local_dial_started_at_ms.is_some())
                .count(),
            2
        );
        assert!(rows
            .iter()
            .any(|row| row.failure_class.as_deref()
                == Some("pipe already has an in-flight redemption")));
        assert!(rows
            .iter()
            .any(|row| row.failure_class.as_deref()
                == Some("per-peer pending relay dial limit reached")));
        shared.shutdown.cancel();
        timeout(PROMPT, manager.cancel_relay_dials()).await.unwrap();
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
            fixture.shared.shutdown.cancel();
            timeout(PROMPT, task)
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
        let attempts = fixture.shared.store.rdv_relay_attempts().unwrap();
        assert_eq!(attempts.len(), 2);
        for row in attempts {
            assert!(row.local_dial_started_at_ms.is_some());
            assert!(row.receipt_to_dial_monotonic_ms.unwrap() < 2_000);
            assert!(row.local_pipe_open_at_ms.is_some());
            assert!(row.local_relay_ready_at_ms.is_none());
        }
        finish(fixture, task).await;
    }
}
