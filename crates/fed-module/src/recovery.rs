#[cfg(test)]
mod tests {
    use crate::{
        runtime::{PeerAdmission, RecoveryOwner},
        store::{FedStore, SendLogRow},
    };
    use cortexkit_fed_client::{
        pending_status_queries, reconcile_peer,
        test_probes::{
            advance_watermark, settle_recorded, EffectStatusQueryPacer, OwnedRowAction,
            TestRecoveryProbe,
        },
        PendingStatusQueries, ReconcileResult, RecoveryContext as ClientRecoveryContext,
        RecoveryPermit, RecoverySettlement, StatusQueryAnswer, UnrecordedSettlement,
        EFFECT_STATUS_CONCURRENT_LIMIT,
    };
    use fed_core::{
        frame::{CallFrameKind, EffectRef, EffectStatusKind},
        session::SessionHandle,
    };
    use std::{sync::Arc, time::Duration};
    use tokio::{
        sync::{oneshot, Mutex},
        time::sleep,
    };
    type RecoveryContext = ClientRecoveryContext<PeerAdmission, RecoveryOwner>;

    fn owned_row_action(effect: &EffectRef, row: Option<SendLogRow>) -> OwnedRowAction {
        cortexkit_fed_client::test_probes::owned_row_action(
            effect,
            row.map(TryInto::try_into).transpose().unwrap(),
        )
    }

    fn settle_state(
        store: &Arc<FedStore>,
        admission: &Arc<PeerAdmission>,
        effect: &EffectRef,
        state: &str,
    ) -> bool {
        let state = match state {
            "not_sent" => UnrecordedSettlement::NotSent,
            _ => panic!("unexpected settlement fixture {state}"),
        };
        cortexkit_fed_client::test_probes::settle_state(store, admission, effect, state)
    }

    #[tokio::test]
    async fn client_store_cannot_publish_a_callosum_pin() {
        use cortexkit_fed_client::ClientStore;

        let harness = Harness::new().await;
        let peer = DeviceKeypair::generate().unwrap().public();
        assert!(harness.store.roster_entry(peer).unwrap().is_none());
        assert!(!harness.store.is_pinned(peer).unwrap());
        assert!(matches!(
            harness.store.pin_peer(peer),
            Err(cortexkit_fed_client::StoreError::Unsupported)
        ));
        assert!(harness.store.roster_entry(peer).unwrap().is_none());
        assert!(!harness.store.is_pinned(peer).unwrap());
        harness.cleanup();
    }

    #[tokio::test]
    async fn poisoned_reconnect_classifies_unsettled_misses_without_crossing_the_sentinel() {
        for complete in [false, true] {
            let mut harness = Harness::new_with_peer_features_and_keepalive(
                vec![FEATURE_EFFECTS_V1.to_string()],
                1_000,
            )
            .await;
            let sentinel = harness.insert_unsettled(5);
            assert!(settle_recorded(
                &harness.store,
                &harness.admission,
                &sentinel,
                CallFrameKind::Response,
                b"recorded"
            ));
            let recovery = harness.spawn_recovery();
            assert_eq!(harness.next_status_query().await, sentinel);
            harness
                .send_status(&sentinel, EffectStatusKind::NotFound, None, true, vec![])
                .await;
            assert_eq!(recovery.await.unwrap(), ReconcileResult::CompletePoisoned);
            assert!(harness
                .store
                .is_peer_epoch_poisoned(&harness.peer_fp, "peer-ledger-epoch"));
            let unsettled = harness.insert_unsettled(6);
            let reconnect = harness.spawn_recovery();
            assert_eq!(harness.next_status_query().await, sentinel);
            harness
                .send_status(&sentinel, EffectStatusKind::NotFound, None, true, vec![])
                .await;
            assert_eq!(
                timeout(Duration::from_secs(30), harness.next_status_query())
                    .await
                    .expect("poisoned reconnect must query unsettled rows"),
                unsettled
            );
            harness
                .send_status(
                    &unsettled,
                    EffectStatusKind::NotFound,
                    None,
                    complete,
                    vec![],
                )
                .await;
            assert_eq!(
                reconnect.await.unwrap(),
                ReconcileResult::CompletePoisoned,
                "a settled log at a poisoned epoch is not an ordinary completion"
            );
            assert_eq!(
                harness
                    .store
                    .send_log_get(&unsettled)
                    .unwrap()
                    .unwrap()
                    .state,
                "ambiguous"
            );
            match harness
                .next_peer_frame(Duration::from_secs(30))
                .await
                .header
            {
                FedHeader::Keepalive {
                    confirmed_watermark,
                    ..
                } => assert!(
                    confirmed_watermark.is_none(),
                    "poisoned reconciliation must not publish a watermark past the sentinel"
                ),
                other => panic!("expected keepalive, got {other:?}"),
            }
            harness.cleanup();
        }
    }
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        frame::{encode_frame, FedFrame, FedHeader, FrameAssembler},
        identity::DeviceKeypair,
        session::{
            effect_status_result_header, exchange_hello, HelloParams, SessionDriver, SessionEvent,
            FEATURE_EFFECTS_V1,
        },
        transport::{initiate, respond, NoiseSession, RecordReader},
    };
    use std::collections::VecDeque;

    use tokio::{
        io::DuplexStream,
        time::{timeout, Instant},
    };

    const PEER_INCARNATION: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";

    struct Harness {
        root: std::path::PathBuf,
        store: Arc<FedStore>,
        peer_fp: String,
        peer_ledger_epoch: String,
        handle: SessionHandle,
        pending: PendingStatusQueries,
        recovery_lock: Arc<Mutex<()>>,
        admission: Arc<PeerAdmission>,
        peer_stream: DuplexStream,
        peer_noise: NoiseSession,
        /// `respond_after_synthetic_rtt` times out peer receives and carries
        /// on, so a partly read record must outlive the receive that timed out.
        peer_records: RecordReader,
        peer_assembler: FrameAssembler,
        pump_task: tokio::task::JoinHandle<()>,
        driver_task: tokio::task::JoinHandle<()>,
    }

    impl Harness {
        async fn new() -> Self {
            Self::new_with_peer_features(vec![FEATURE_EFFECTS_V1.to_string()]).await
        }

        async fn new_with_peer_features(peer_features: Vec<String>) -> Self {
            Self::new_with_peer_features_and_keepalive(
                peer_features,
                fed_core::profile::MAX_KEEPALIVE_MS,
            )
            .await
        }

        async fn new_with_peer_features_and_keepalive(
            peer_features: Vec<String>,
            keepalive_ms: u64,
        ) -> Self {
            let root = temp_dir("recovery");
            let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
            let bob = DeviceKeypair::generate().unwrap();
            let mut peer_params = params("peer", PEER_INCARNATION);
            peer_params.ledger_epoch = "peer-ledger-epoch".into();
            Self::connect(root, store, bob, peer_params, peer_features, keepalive_ms).await
        }

        async fn connect(
            root: std::path::PathBuf,
            store: Arc<FedStore>,
            bob: DeviceKeypair,
            mut peer_params: HelloParams,
            peer_features: Vec<String>,
            keepalive_ms: u64,
        ) -> Self {
            let alice = DeviceKeypair::generate().unwrap();
            // The answers of a computer that isn't paired are recorded without
            // their bodies.
            store.pair_device_for_test(bob.public()).unwrap();
            let peer_fp = bob.public().fingerprint();
            let (mut origin_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
            let bob_pub = bob.public();
            let pinned = [alice.public()];
            let (origin_noise, peer_noise) = tokio::join!(
                initiate(
                    &mut origin_stream,
                    std::sync::Arc::new(alice.clone()),
                    bob_pub
                ),
                respond(&mut peer_stream, std::sync::Arc::new(bob.clone()), &pinned),
            );
            let (mut origin_noise, mut peer_noise) = (origin_noise.unwrap(), peer_noise.unwrap());
            let mut origin_params = params("origin", store.effect_incarnation());
            origin_params.ledger_epoch = store.ledger_epoch().into();
            origin_params.keepalive_interval_ms = keepalive_ms;
            peer_params.keepalive_interval_ms = keepalive_ms;
            peer_params.features = peer_features;
            let (origin_negotiated, peer_negotiated) = tokio::join!(
                exchange_hello(&mut origin_stream, &mut origin_noise, &origin_params),
                exchange_hello(&mut peer_stream, &mut peer_noise, &peer_params),
            );
            let origin_negotiated = origin_negotiated.unwrap();
            let peer_ledger_epoch = origin_negotiated.peer_ledger_epoch.clone();
            let (driver, handle, events) = SessionDriver::new(
                origin_stream,
                origin_noise,
                origin_negotiated,
                origin_params,
            );
            let driver_task = tokio::spawn(driver.run());
            let peer_negotiated = peer_negotiated.unwrap();
            let pending = pending_status_queries();
            let pump_task = spawn_status_pump(events, Arc::clone(&pending));
            let admission = PeerAdmission::new();
            Self {
                root,
                store,
                peer_fp,
                peer_ledger_epoch,
                handle,
                pending,
                recovery_lock: Arc::new(Mutex::new(())),
                admission,
                peer_stream,
                peer_noise,
                peer_records: RecordReader::new(),
                peer_assembler: FrameAssembler::new(peer_negotiated.peer_max_body_bytes as usize),
                pump_task,
                driver_task,
            }
        }

        fn insert_unsettled(&self, seq: u64) -> EffectRef {
            self.insert_unsettled_state(seq, "intent")
        }

        fn insert_unsettled_state(&self, seq: u64, state: &str) -> EffectRef {
            assert!(matches!(state, "intent" | "sent"));
            let effect = EffectRef {
                incarnation: self.store.incarnation().to_string(),
                seq,
            };
            self.store
                .send_log_intent(
                    &self.peer_fp,
                    PEER_INCARNATION,
                    "peer-ledger-epoch",
                    &effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
            if state == "sent" {
                self.store.seed_legacy_sent(&effect).unwrap();
            }
            effect
        }

        fn spawn_recovery(&self) -> tokio::task::JoinHandle<ReconcileResult> {
            self.spawn_recovery_with_probe(None)
        }

        fn spawn_recovery_with_probe(
            &self,
            probe: Option<Arc<TestRecoveryProbe>>,
        ) -> tokio::task::JoinHandle<ReconcileResult> {
            let store = Arc::clone(&self.store);
            let peer_fp = self.peer_fp.clone();
            let handle = self.handle.clone();
            let pending = Arc::clone(&self.pending);
            let lock = Arc::clone(&self.recovery_lock);
            let admission = Arc::clone(&self.admission);
            let peer_ledger_epoch = self.peer_ledger_epoch.clone();
            tokio::spawn(async move {
                let mut permit = RecoveryPermit::acquire(lock).await;
                permit.probe = probe;
                reconcile_peer(
                    store,
                    peer_fp,
                    peer_ledger_epoch,
                    handle,
                    pending,
                    RecoveryContext {
                        owner: None,
                        admission,
                    },
                    &permit,
                )
                .await
            })
        }

        async fn next_status_query(&mut self) -> EffectRef {
            // An anti-hang bound only: the query's arrival time is not under
            // test, and a whole-suite mutation run on a 2-vCPU CI runner can
            // delay it well past a second.
            let frame = self.next_peer_frame(Duration::from_secs(30)).await;
            match frame.header {
                FedHeader::EffectStatus { effect } => {
                    assert!(frame.body.is_empty());
                    effect
                }
                other => panic!("expected effect_status, got {other:?}"),
            }
        }

        /// Answers each query `synthetic_rtt` after it arrives, and returns the
        /// most queries that were ever outstanding at once.
        async fn respond_after_synthetic_rtt(
            &mut self,
            query_count: usize,
            synthetic_rtt: Duration,
        ) -> usize {
            let mut waiting = VecDeque::new();
            let mut received = 0;
            let mut answered = 0;
            let mut peak_outstanding = 0;
            while answered < query_count {
                peak_outstanding = peak_outstanding.max(waiting.len());
                let Some((due, _)) = waiting.front() else {
                    let effect = self.next_status_query().await;
                    waiting.push_back((Instant::now() + synthetic_rtt, effect));
                    received += 1;
                    continue;
                };
                let wait = due.saturating_duration_since(Instant::now());
                if received < query_count && !wait.is_zero() {
                    if let Ok(effect) = timeout(wait, self.next_status_query()).await {
                        waiting.push_back((Instant::now() + synthetic_rtt, effect));
                        received += 1;
                        continue;
                    }
                } else if received == query_count && !wait.is_zero() {
                    sleep(wait).await;
                }

                let (_, effect) = waiting.pop_front().unwrap();
                self.send_status(&effect, EffectStatusKind::NotFound, None, true, vec![])
                    .await;
                answered += 1;
            }
            peak_outstanding
        }

        fn state(&self, effect: &EffectRef) -> String {
            self.store.send_log_get(effect).unwrap().unwrap().state
        }

        fn watermark(&self) -> Option<EffectRef> {
            self.store
                .send_log_settled_watermark(&self.peer_fp)
                .unwrap()
        }

        async fn wait_for_state(&self, effect: &EffectRef, state: &str) {
            timeout(Duration::from_secs(30), async {
                while self.state(effect) != state {
                    sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{effect:?} is {} and not {state}", self.state(effect)));
        }

        async fn wait_until_answer_consumed(&self, effect: &EffectRef) {
            timeout(Duration::from_secs(30), async {
                while self.pending.lock().await.contains_key(effect) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("status answer should reach the recovery query");
            sleep(Duration::from_millis(10)).await;
        }

        async fn next_peer_frame(&mut self, within: Duration) -> FedFrame {
            let mut plaintext = Vec::new();
            timeout(
                within,
                self.peer_records.recv_chunk(
                    &mut self.peer_noise,
                    &mut self.peer_stream,
                    &mut plaintext,
                ),
            )
            .await
            .expect("peer frame timed out")
            .unwrap();
            let mut frames = self.peer_assembler.feed(&plaintext).unwrap();
            assert_eq!(frames.len(), 1);
            frames.pop().unwrap()
        }

        async fn send_status(
            &mut self,
            effect: &EffectRef,
            status: EffectStatusKind,
            k: Option<CallFrameKind>,
            ledger_complete: bool,
            body: Vec<u8>,
        ) {
            self.send_status_at_epoch(
                effect,
                "peer-ledger-epoch",
                (status, k, false, ledger_complete),
                body,
            )
            .await;
        }

        async fn send_status_with_body_omitted(
            &mut self,
            effect: &EffectRef,
            status: EffectStatusKind,
            k: Option<CallFrameKind>,
            body_omitted: bool,
            ledger_complete: bool,
            body: Vec<u8>,
        ) {
            self.send_status_at_epoch(
                effect,
                "peer-ledger-epoch",
                (status, k, body_omitted, ledger_complete),
                body,
            )
            .await;
        }

        async fn send_status_at_epoch(
            &mut self,
            effect: &EffectRef,
            ledger_epoch: &str,
            status: (EffectStatusKind, Option<CallFrameKind>, bool, bool),
            body: Vec<u8>,
        ) {
            let (status, k, body_omitted, ledger_complete) = status;
            let header = effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                ledger_epoch,
                status,
                k,
                body_omitted,
                ledger_complete,
            );
            let frame = encode_frame(&header, &body).unwrap();
            self.peer_noise
                .send_all(&mut self.peer_stream, &frame)
                .await
                .unwrap();
        }

        fn cleanup(self) {
            self.pump_task.abort();
            self.driver_task.abort();
            std::fs::remove_dir_all(&self.root).ok();
        }
    }

    #[tokio::test]
    async fn restored_store_recovery_fences_misses_but_recovers_surviving_outcomes() {
        use crate::store::{device_configuration_cli_write, PairedDevice, PermissionGroup};

        let root = temp_dir("restore-recovery-origin");
        let peer_root = temp_dir("restore-recovery-peer");
        let local = descriptor(&root);
        let remote = descriptor(&peer_root);
        let peer_db = peer_root.join("store.db");
        let backup = peer_root.join("backup.db");
        let bob = DeviceKeypair::generate().unwrap();
        let peer_fp = bob.public().fingerprint();
        let origin = FedStore::open_for_serving(&local).unwrap();
        let peer = FedStore::open_for_serving(&remote).unwrap();
        let saved_incarnation = peer.effect_incarnation().to_owned();
        let saved_epoch = peer.ledger_epoch().to_owned();
        device_configuration_cli_write(&root.join("store.db"), |config| {
            config.groups.insert(
                "allowed".into(),
                PermissionGroup {
                    expose: vec![serde_json::json!({"module":"remote","tool":"mutate"})],
                    share_operations: Vec::new(),
                },
            );
            config.devices.push(PairedDevice {
                public_key: bob.public(),
                name: "Peer".into(),
                address: None,
                bind_session: "personal".into(),
                permission_group: Some("allowed".into()),
            });
            Ok(())
        })
        .unwrap();
        let pairing = origin.device_configuration().unwrap();
        let pairing_incarnation = origin.incarnation().to_owned();
        let first_start = origin.effect_incarnation().to_owned();
        let [retained, lost] = std::array::from_fn(|_| {
            let effect = EffectRef {
                incarnation: first_start.clone(),
                seq: origin.next_seq().unwrap(),
            };
            origin
                .send_log_intent(
                    &peer_fp,
                    &saved_incarnation,
                    &saved_epoch,
                    &effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
            effect
        });
        let record = |store: &FedStore, effect: &EffectRef, body: &[u8]| {
            store
                .ledger_admit_typed("origin", effect, 32, 8, 1024, 0, None, &mut || true)
                .unwrap();
            store
                .ledger_record("origin", effect, "response", body, false, 0)
                .unwrap();
        };
        record(&peer, &retained, b"retained outcome");
        drop(peer);
        std::fs::copy(&peer_db, &backup).unwrap();
        let peer = FedStore::open(&remote).unwrap();
        record(&peer, &lost, b"rolled-back outcome");
        drop((origin, peer));

        let second_start = FedStore::open_for_serving(&local)
            .unwrap()
            .effect_incarnation()
            .to_owned();
        let origin = Arc::new(FedStore::open_for_serving(&local).unwrap());
        assert_eq!(origin.incarnation(), pairing_incarnation);
        assert_eq!(origin.device_configuration().unwrap(), pairing);
        std::fs::copy(&backup, &peer_db).unwrap();
        let peer = FedStore::open_for_serving(&remote).unwrap();
        let current = EffectRef {
            incarnation: origin.effect_incarnation().into(),
            seq: origin.next_seq().unwrap(),
        };
        origin
            .send_log_intent(
                &peer_fp,
                peer.effect_incarnation(),
                peer.ledger_epoch(),
                &current,
                "remote",
                "mutate",
            )
            .unwrap();
        let mut peer_params = params("peer", peer.effect_incarnation());
        peer_params.ledger_epoch = peer.ledger_epoch().into();
        let mut harness = Harness::connect(
            root,
            origin,
            bob,
            peer_params,
            vec![FEATURE_EFFECTS_V1.into()],
            60_000,
        )
        .await;
        let recovery = harness.spawn_recovery();
        for _ in 0..3 {
            let queried = harness.next_status_query().await;
            let (header, body) =
                crate::runtime::effect_status_answer(&peer, "origin", &queried, 1024);
            let frame = encode_frame(&header, &body).unwrap();
            harness
                .peer_noise
                .send_all(&mut harness.peer_stream, &frame)
                .await
                .unwrap();
        }
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        let settled = |effect| harness.store.send_log_get(effect).unwrap().unwrap();
        assert_eq!(
            settled(&lost).state,
            "ambiguous",
            "the old epoch cannot prove non-dispatch"
        );
        assert_eq!(settled(&current).state, "not_sent");
        assert_eq!(
            settled(&retained).outcome_body.as_deref(),
            Some(b"retained outcome".as_slice())
        );
        assert_ne!(second_start, first_start);
        assert_ne!(current.incarnation, second_start);
        assert_ne!(peer.effect_incarnation(), saved_incarnation);
        harness.cleanup();
        drop(peer);
        std::fs::remove_dir_all(peer_root).unwrap();
    }

    /// A change refused because its session ended was never sent, but the
    /// refusal can't say so: a copy may run on the caller's next connection.
    /// The caller must not settle on it, and hears after reconnecting that the
    /// change never ran.
    #[tokio::test]
    async fn a_change_refused_as_its_session_ended_is_proven_not_sent_after_reconnecting() {
        use crate::runtime::tests::ended_session_tests::{
            refuse_while_session_ends, SessionEnding,
        };

        for ending in SessionEnding::ALL {
            let root = temp_dir("ended-session-origin");
            let origin = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
            let effect = EffectRef {
                incarnation: origin.effect_incarnation().into(),
                seq: origin.next_seq().unwrap(),
            };
            let refused = refuse_while_session_ends(ending, &effect).await;
            let serving = &refused.store;
            assert!(
                cortexkit_fed_client::nonsettling_terminal(
                    CallFrameKind::Error,
                    &refused.refusal,
                    false
                )
                .is_some(),
                "{ending:?}: the caller settled on the refusal"
            );
            assert!(
                !cortexkit_fed_client::settles_on_live_session(
                    CallFrameKind::Error,
                    &refused.refusal,
                    false
                ),
                "{ending:?}: the caller asked on the session that ended"
            );

            let bob = DeviceKeypair::generate().unwrap();
            origin
                .send_log_intent(
                    &bob.public().fingerprint(),
                    serving.effect_incarnation(),
                    serving.ledger_epoch(),
                    &effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
            let mut peer_params = params("peer", serving.effect_incarnation());
            peer_params.ledger_epoch = serving.ledger_epoch().into();
            let features = vec![FEATURE_EFFECTS_V1.into()];
            let mut harness =
                Harness::connect(root, origin, bob, peer_params, features, 60_000).await;
            let recovery = harness.spawn_recovery();
            assert_eq!(harness.next_status_query().await, effect);
            let (header, body) =
                crate::runtime::effect_status_answer(serving, &refused.peer_fp, &effect, 1024);
            let frame = encode_frame(&header, &body).unwrap();
            harness
                .peer_noise
                .send_all(&mut harness.peer_stream, &frame)
                .await
                .unwrap();
            assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                "not_sent",
                "{ending:?}"
            );
            harness.cleanup();
            refused.cleanup();
        }
    }

    fn spawn_status_pump(
        mut events: tokio::sync::mpsc::Receiver<SessionEvent>,
        pending: PendingStatusQueries,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    SessionEvent::Frame(frame) => {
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
                    SessionEvent::CatalogFrame { .. }
                    | SessionEvent::ShareFrame { .. }
                    | SessionEvent::Keepalive { .. }
                    | SessionEvent::RekeyDue { .. }
                    | SessionEvent::SessionAssertion { .. }
                    | SessionEvent::AndroidSessionSignature { .. } => {}
                    SessionEvent::Closed(_) => {
                        pending.lock().await.clear();
                        break;
                    }
                }
            }
        })
    }

    fn params(name: &str, incarnation: &str) -> HelloParams {
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            // The longest interval hello allows. The harness's scripted peer
            // only reads status queries and never sends a keepalive, so with a
            // short interval the origin driver's keepalive (sent every
            // interval) or its staleness reap (three intervals) cut into any
            // test slowed down by a loaded host: the peer reads a keepalive
            // where it expects a query, or sees EOF. At 60 s neither fires in
            // a test's lifetime; none of these tests is about keepalive.
            keepalive_interval_ms: fed_core::profile::MAX_KEEPALIVE_MS,
            incarnation: incarnation.to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: vec![FEATURE_EFFECTS_V1.to_string()],
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "subc-federation-recovery-test".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fed-recovery-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn concurrent_reconciliations_require_one_serial_barrier_per_peer() {
        let lock = Arc::new(Mutex::new(()));
        let first = RecoveryPermit::acquire(Arc::clone(&lock)).await;
        let (entered_tx, mut entered_rx) = oneshot::channel();
        let second = tokio::spawn(async move {
            let _permit = RecoveryPermit::acquire(lock).await;
            let _ = entered_tx.send(());
        });

        // A second reconciliation cannot begin its scan while the first owns the barrier.
        assert!(timeout(Duration::from_millis(50), &mut entered_rx)
            .await
            .is_err());
        drop(first);
        timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("second reconciliation did not acquire the released barrier")
            .unwrap();
        second.await.unwrap();
    }

    #[test]
    fn status_answer_decodes_wire_variants() {
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                false,
                true,
                false,
                "peer-ledger-epoch".to_string(),
                b"ok".to_vec(),
            ),
            Some(StatusQueryAnswer::Recorded { body, .. }) if body == b"ok"
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::NotFound,
                None,
                false,
                false,
                false,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::NotFound {
                ledger_complete: false,
                ..
            })
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Expired,
                None,
                false,
                true,
                false,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::Expired { .. })
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Busy,
                None,
                false,
                true,
                false,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::Busy { .. })
        ));
        assert!(StatusQueryAnswer::from_wire(
            EffectStatusKind::Recorded,
            None,
            false,
            true,
            false,
            "peer-ledger-epoch".to_string(),
            vec![]
        )
        .is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn effect_status_query_pacer_issues_no_more_than_thirty_two_per_second() {
        let pacer = EffectStatusQueryPacer::new();
        let started = Instant::now();

        for _ in 0..=32 {
            pacer.wait().await;
        }

        assert_eq!(started.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn recorded_sentinel_gates_the_unsettled_query_pipeline() {
        let mut harness = Harness::new().await;
        let sentinel = harness.insert_unsettled(1);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"sentinel"
        ));
        let unsettled = harness.insert_unsettled(2);
        let recovery = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, sentinel);
        assert!(
            timeout(Duration::from_millis(100), harness.next_status_query())
                .await
                .is_err(),
            "unsettled queries must wait for the sentinel result"
        );
        harness
            .send_status_with_body_omitted(
                &sentinel,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;

        assert_eq!(harness.next_status_query().await, unsettled);
        harness
            .send_status(&unsettled, EffectStatusKind::NotFound, None, true, vec![])
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness
                .store
                .send_log_get(&unsettled)
                .unwrap()
                .unwrap()
                .state,
            "not_sent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_settles_each_row_with_its_own_answer_after_scrambled_replies()
    {
        let mut harness = Harness::new().await;
        let effects = (1..=3)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let recovery = harness.spawn_recovery();

        let mut queried = Vec::new();
        for _ in &effects {
            queried.push(harness.next_status_query().await);
        }
        queried.sort_by_key(|effect| effect.seq);
        assert_eq!(queried, effects);

        harness
            .send_status(
                &effects[2],
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                b"third".to_vec(),
            )
            .await;
        harness.wait_for_state(&effects[2], "recorded").await;
        for effect in &effects[..2] {
            assert_eq!(harness.state(effect), "intent");
        }

        harness
            .send_status(&effects[1], EffectStatusKind::Expired, None, true, vec![])
            .await;
        harness.wait_for_state(&effects[1], "ambiguous").await;
        assert_eq!(harness.state(&effects[0]), "intent");
        assert_eq!(
            harness.watermark(),
            None,
            "the settled prefix must not pass the open first row"
        );
        assert!(!recovery.is_finished());

        harness
            .send_status(&effects[0], EffectStatusKind::NotFound, None, true, vec![])
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);

        assert_eq!(harness.state(&effects[0]), "not_sent");
        assert_eq!(harness.state(&effects[1]), "ambiguous");
        let recorded = harness.store.send_log_get(&effects[2]).unwrap().unwrap();
        assert_eq!(recorded.state, "recorded");
        assert_eq!(recorded.outcome_body.as_deref(), Some(&b"third"[..]));
        assert_eq!(harness.watermark(), Some(effects[2].clone()));
        harness.cleanup();
    }

    fn recovery_probe() -> (
        Arc<TestRecoveryProbe>,
        tokio::sync::watch::Receiver<(usize, usize)>,
    ) {
        let (progress, receiver) = tokio::sync::watch::channel((0, 0));
        (
            Arc::new(TestRecoveryProbe {
                progress,
                watermarks: std::sync::atomic::AtomicUsize::new(0),
                settle_units: std::sync::atomic::AtomicUsize::new(0),
                held_bytes: std::sync::atomic::AtomicUsize::new(0),
            }),
            receiver,
        )
    }

    #[tokio::test]
    async fn slow_first_recovery_answer_keeps_completed_answer_window_bounded() {
        let mut harness = Harness::new().await;
        let limit = EFFECT_STATUS_CONCURRENT_LIMIT;
        let effects = (1..=(2 * limit) as u64)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        const BODY: usize = 10_000;
        let (probe, mut progress) = recovery_probe();
        let recovery = harness.spawn_recovery_with_probe(Some(Arc::clone(&probe)));
        for effect in effects.iter().take(limit) {
            assert_eq!(harness.next_status_query().await, *effect);
        }
        for effect in effects.iter().take(limit).skip(1) {
            harness
                .send_status(
                    effect,
                    EffectStatusKind::Recorded,
                    Some(CallFrameKind::Response),
                    true,
                    vec![7; BODY],
                )
                .await;
        }
        for effect in effects.iter().take(limit).skip(1) {
            harness.wait_for_state(effect, "recorded").await;
        }
        assert_eq!(harness.state(&effects[0]), "intent");
        assert_eq!(harness.watermark(), None);

        // Each answer made room for one more question. The silent first one
        // still counts, so the last row has to wait.
        for effect in &effects[limit..2 * limit - 1] {
            assert_eq!(harness.next_status_query().await, *effect);
        }
        timeout(Duration::from_secs(30), async {
            while progress.borrow().0 < limit - 1 {
                progress.changed().await.unwrap();
            }
        })
        .await
        .expect("recovery answers must be consumed");
        assert!(
            timeout(Duration::from_millis(100), harness.next_status_query())
                .await
                .is_err(),
            "no seventeenth question may be open at once"
        );
        for effect in &effects[limit..2 * limit - 1] {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        assert_eq!(harness.next_status_query().await, effects[2 * limit - 1]);
        for effect in [&effects[2 * limit - 1], &effects[0]] {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .unwrap()
                .unwrap(),
            ReconcileResult::Complete
        );
        assert_eq!(harness.watermark(), effects.last().cloned());
        let held = probe.held_bytes.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            (BODY..=limit * BODY).contains(&held),
            "{held} bytes of outcomes waited for their settlement at once"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn recovery_publishes_one_final_watermark() {
        let mut harness = Harness::new().await;
        let effects = (1..=3)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let (probe, _) = recovery_probe();
        let recovery = harness.spawn_recovery_with_probe(Some(Arc::clone(&probe)));
        for effect in &effects {
            assert_eq!(harness.next_status_query().await, *effect);
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .unwrap()
                .unwrap(),
            ReconcileResult::Complete
        );
        assert_eq!(
            probe.watermarks.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "recovery must publish one watermark for the settled batch"
        );
        assert_eq!(
            harness
                .store
                .send_log_settled_watermark(&harness.peer_fp)
                .unwrap(),
            Some(effects[2].clone())
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn incomplete_recovery_batch_publishes_only_the_settled_prefix() {
        let mut harness = Harness::new().await;
        let effects = (1..=3)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let (probe, _) = recovery_probe();
        let recovery = harness.spawn_recovery_with_probe(Some(Arc::clone(&probe)));
        for effect in &effects {
            assert_eq!(harness.next_status_query().await, *effect);
        }
        for effect in &effects[..2] {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        // The peer stays too busy for the third.
        for asked in 1..=3 {
            harness
                .send_status(&effects[2], EffectStatusKind::Busy, None, true, vec![])
                .await;
            if asked < 3 {
                assert_eq!(harness.next_status_query().await, effects[2]);
            }
        }
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .unwrap()
                .unwrap(),
            ReconcileResult::Incomplete
        );
        assert_eq!(
            probe.watermarks.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            harness
                .store
                .send_log_settled_watermark(&harness.peer_fp)
                .unwrap(),
            Some(effects[1].clone())
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&effects[2])
                .unwrap()
                .unwrap()
                .state,
            "intent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_leaves_only_the_row_with_the_omitted_body() {
        let mut harness = Harness::new().await;
        let effects = (1..=4)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let recovery = harness.spawn_recovery();
        for _ in &effects {
            harness.next_status_query().await;
        }

        for effect in effects[2..].iter().rev() {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
            harness.wait_until_answer_consumed(effect).await;
        }
        harness
            .send_status_with_body_omitted(
                &effects[1],
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;
        harness.wait_until_answer_consumed(&effects[1]).await;
        harness
            .send_status(&effects[0], EffectStatusKind::NotFound, None, true, vec![])
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(harness.state(&effects[1]), "intent");
        for effect in [&effects[0], &effects[2], &effects[3]] {
            assert_eq!(
                harness.state(effect),
                "not_sent",
                "every other row has its answer"
            );
        }
        assert_eq!(harness.watermark(), Some(effects[0].clone()));
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_has_multiple_queries_in_flight() {
        let mut harness = Harness::new().await;
        let effects = (1..=3)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let recovery = harness.spawn_recovery();

        let first = harness.next_status_query().await;
        let second = harness.next_status_query().await;
        assert_ne!(
            first, second,
            "a second query must issue before the first reply"
        );
        let third = harness.next_status_query().await;
        for effect in [&first, &second, &third] {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert!(effects.iter().all(|effect| {
            harness.store.send_log_get(effect).unwrap().unwrap().state == "not_sent"
        }));
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_bounds_queries_at_responder_limit() {
        let mut harness = Harness::new().await;
        let effects = (1..=20)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let recovery = harness.spawn_recovery();

        let mut first_wave = Vec::new();
        for _ in 0..EFFECT_STATUS_CONCURRENT_LIMIT {
            first_wave.push(harness.next_status_query().await);
        }
        first_wave.sort_by_key(|effect| effect.seq);
        assert_eq!(first_wave, effects[..EFFECT_STATUS_CONCURRENT_LIMIT]);
        assert!(
            timeout(Duration::from_millis(100), harness.next_status_query())
                .await
                .is_err(),
            "no seventeenth query may issue while sixteen replies are outstanding"
        );

        for effect in &first_wave {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        let mut second_wave = Vec::new();
        for _ in EFFECT_STATUS_CONCURRENT_LIMIT..effects.len() {
            second_wave.push(harness.next_status_query().await);
        }
        for effect in &second_wave {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert!(effects.iter().all(|effect| {
            harness.store.send_log_get(effect).unwrap().unwrap().state == "not_sent"
        }));
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_settles_normal_batch_with_synthetic_rtt() {
        const ROWS: usize = 8;
        const SYNTHETIC_RTT: Duration = Duration::from_millis(100);

        let mut harness = Harness::new().await;
        let effects = (1..=ROWS as u64)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let started = Instant::now();
        let recovery = harness.spawn_recovery();
        let peak_outstanding = harness
            .respond_after_synthetic_rtt(ROWS, SYNTHETIC_RTT)
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        eprintln!(
            "synthetic reconcile: rows={ROWS} rtt_ms={} elapsed_ms={} peak_outstanding={peak_outstanding}",
            SYNTHETIC_RTT.as_millis(),
            started.elapsed().as_millis(),
        );

        // Assert overlap, not elapsed time: a loaded CI runner can take longer
        // than the serial floor even when queries overlap. Serial reconciliation
        // never has more than one query outstanding, because it sends the next
        // query only after the previous reply.
        assert!(
            peak_outstanding >= 2,
            "round trips must overlap: at most {peak_outstanding} query was ever outstanding"
        );
        assert!(effects.iter().all(|effect| {
            harness.store.send_log_get(effect).unwrap().unwrap().state == "not_sent"
        }));
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_records_recorded_answers_and_advances_watermark() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status(
                &effect,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                b"ok".to_vec(),
            )
            .await;
        timeout(Duration::from_secs(30), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "recorded");
        assert_eq!(row.outcome_kind.as_deref(), Some("response"));
        assert_eq!(row.outcome_body.as_deref(), Some(&b"ok"[..]));
        assert_eq!(
            harness
                .store
                .send_log_settled_watermark(&harness.peer_fp)
                .unwrap(),
            Some(effect)
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_maps_complete_misses_to_not_sent() {
        for (seq, state) in [(1, "intent"), (2, "sent")] {
            let mut harness = Harness::new().await;
            let effect = harness.insert_unsettled_state(seq, state);
            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                state
            );
            let task = harness.spawn_recovery();

            assert_eq!(harness.next_status_query().await, effect);
            harness
                .send_status(&effect, EffectStatusKind::NotFound, None, true, Vec::new())
                .await;
            timeout(Duration::from_secs(30), task)
                .await
                .expect("recovery should finish")
                .unwrap();

            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                "not_sent",
                "{state} recovery must use the same complete-miss settlement"
            );
            harness.cleanup();
        }
    }

    #[tokio::test]
    async fn non_dispatch_recovery_requires_agreement_of_intent_hello_and_answer_epochs() {
        for persisted in ["peer-ledger-epoch", "previous-ledger-epoch"] {
            for answer_epoch in [
                "peer-ledger-epoch",
                "other-answer-epoch",
                "previous-ledger-epoch",
            ] {
                let mut harness = Harness::new().await;
                let effect = EffectRef {
                    incarnation: harness.store.incarnation().into(),
                    seq: 1,
                };
                harness
                    .store
                    .send_log_intent(
                        &harness.peer_fp,
                        PEER_INCARNATION,
                        persisted,
                        &effect,
                        "remote",
                        "mutate",
                    )
                    .unwrap();
                let task = harness.spawn_recovery();
                assert_eq!(harness.next_status_query().await, effect);
                // A non-dispatch proof has no special wire word: recovery sees
                // exactly the complete miss supported by effects-v1 origins.
                harness
                    .send_status_at_epoch(
                        &effect,
                        answer_epoch,
                        (EffectStatusKind::NotFound, None, false, true),
                        vec![],
                    )
                    .await;
                assert_eq!(
                    timeout(Duration::from_secs(30), task)
                        .await
                        .unwrap()
                        .unwrap(),
                    ReconcileResult::Complete
                );
                assert_eq!(
                    harness.store.send_log_get(&effect).unwrap().unwrap().state,
                    if persisted == "peer-ledger-epoch" && answer_epoch == "peer-ledger-epoch" {
                        "not_sent"
                    } else {
                        "ambiguous"
                    },
                    "intent={persisted}, hello=peer-ledger-epoch, answer={answer_epoch}"
                );
                harness.cleanup();
            }
        }
    }

    #[tokio::test]
    async fn reconciliation_maps_incomplete_misses_to_ambiguous() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status(&effect, EffectStatusKind::NotFound, None, false, Vec::new())
            .await;
        timeout(Duration::from_secs(30), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        harness.cleanup();
    }

    /// A host that doesn't ask again must not leave the row open for good.
    #[tokio::test]
    async fn a_host_that_keeps_nothing_open_settles_a_running_call_as_ambiguous() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, effect);
        let header = fed_core::session::effect_status_running_header(
            &effect.incarnation,
            effect.seq,
            "peer-ledger-epoch",
        );
        let frame = encode_frame(&header, &[]).unwrap();
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frame)
            .await
            .unwrap();
        let result = timeout(Duration::from_secs(30), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        assert_eq!(result, ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn recorded_sentinel_accepts_an_omitted_body_as_existence_proof() {
        let mut harness = Harness::new().await;
        let sentinel = harness.insert_unsettled(4);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"recorded"
        ));
        let sentinel_reads_before = harness.store.send_log_sentinel_read_counts();
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, sentinel);
        harness
            .send_status_with_body_omitted(
                &sentinel,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_sentinel_read_counts(),
            (sentinel_reads_before.0, sentinel_reads_before.1 + 1),
            "recovery must re-read the metadata sentinel inside the recovery permit"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn an_omitted_outcome_stays_open_and_never_settles_empty_bytes() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(4);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status_with_body_omitted(
                &effect,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        // An omitted replay body cannot be corrupted into a recorded empty response.
        assert_eq!(harness.state(&effect), "intent");
        assert_eq!(harness.watermark(), None);

        // The next session asks again and may get it.
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status(
                &effect,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                b"long".to_vec(),
            )
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.outcome_body.as_deref(), Some(&b"long"[..]));
        assert_eq!(harness.watermark(), Some(effect));
        harness.cleanup();
    }

    #[tokio::test]
    async fn confirmed_unsettled_answer_settles_ambiguous() {
        let mut harness = Harness::new_with_peer_features(vec![
            FEATURE_EFFECTS_V1.to_string(),
            "effects-v2".to_string(),
        ])
        .await;
        let unsettled = harness.insert_unsettled(5);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, unsettled);
        harness
            .send_status(&unsettled, EffectStatusKind::Confirmed, None, true, vec![])
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness
                .store
                .send_log_get(&unsettled)
                .unwrap()
                .unwrap()
                .state,
            "ambiguous"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn confirmed_sentinel_and_unsettled_answer_do_not_poison_or_prove_not_sent() {
        let mut harness = Harness::new_with_peer_features(vec![
            FEATURE_EFFECTS_V1.to_string(),
            "effects-v2".to_string(),
        ])
        .await;
        let sentinel = harness.insert_unsettled(4);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"recorded"
        ));
        let unsettled = harness.insert_unsettled(5);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, sentinel);
        harness
            .send_status(&sentinel, EffectStatusKind::Confirmed, None, true, vec![])
            .await;
        assert_eq!(harness.next_status_query().await, unsettled);
        harness
            .send_status(&unsettled, EffectStatusKind::Confirmed, None, true, vec![])
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert!(!harness
            .store
            .is_peer_epoch_poisoned(&harness.peer_fp, "peer-ledger-epoch"));
        assert_eq!(
            harness
                .store
                .send_log_get(&unsettled)
                .unwrap()
                .unwrap()
                .state,
            "ambiguous"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn same_epoch_complete_sentinel_miss_durably_poisons_the_epoch() {
        let mut harness = Harness::new().await;
        let sentinel = harness.insert_unsettled(5);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"recorded"
        ));
        harness
            .store
            .age_send_log_settlement_for_test(&sentinel, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        assert_eq!(
            harness
                .store
                .send_log_compact(&harness.peer_fp, "peer-ledger-epoch", 1)
                .unwrap()
                .rows,
            1
        );
        assert!(
            harness
                .store
                .send_log_get(&sentinel)
                .unwrap()
                .unwrap()
                .body_compacted,
            "the highest same-epoch sentinel may lose its body without losing identity"
        );
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, sentinel);
        harness
            .send_status(&sentinel, EffectStatusKind::NotFound, None, true, vec![])
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::CompletePoisoned);
        // Only recorded rows are sentinel-eligible, and a complete miss poisons durably.
        assert!(harness
            .store
            .is_peer_epoch_poisoned(&harness.peer_fp, "peer-ledger-epoch"));
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_reports_session_closed_without_settling() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(6);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness.handle.bye("test_session_close").await.unwrap();

        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .expect("recovery should observe close")
                .unwrap(),
            ReconcileResult::SessionClosed
        );
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn mismatched_epoch_busy_is_classified_after_one_response() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(45);
        let task = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status_at_epoch(
                &effect,
                "different-ledger-epoch",
                (EffectStatusKind::Busy, None, false, false),
                vec![],
            )
            .await;

        // Epoch mismatch outranks Busy, so no retry is allowed after this one response.
        assert_eq!(task.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        assert!(
            timeout(Duration::from_millis(100), harness.next_status_query())
                .await
                .is_err()
        );
        harness.cleanup();
    }

    /// A ledger epoch names one lifetime of the peer's serving ledger; it
    /// changes when the peer's store is recreated. A complete miss ("no such
    /// call") proves non-execution only for the epoch the call was sent under.
    /// Answered under a different epoch, it comes from a fresh ledger that never
    /// saw the call, while the ledger that may have admitted and run it is gone.
    /// Settling `not_sent` there would license a retry of a mutation that may
    /// already have run, so the outcome must settle `ambiguous`.
    #[tokio::test]
    async fn complete_miss_under_a_foreign_ledger_epoch_settles_ambiguous() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(46);
        let task = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status_at_epoch(
                &effect,
                "different-ledger-epoch",
                (EffectStatusKind::NotFound, None, false, true),
                vec![],
            )
            .await;

        assert_eq!(task.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous",
            "a complete miss from another ledger epoch must not prove non-execution"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_leaves_busy_rows_unsettled_after_three_tries() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        for _ in 0..3 {
            assert_eq!(harness.next_status_query().await, effect);
            harness
                .send_status(&effect, EffectStatusKind::Busy, None, true, Vec::new())
                .await;
        }
        timeout(Duration::from_secs(30), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }

    mod blocking_pool {
        include!("recovery_blocking_pool_tests.rs");
    }
}
