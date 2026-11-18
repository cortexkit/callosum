use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use cortexkit_fed_client::{
    pending_status_queries, ClientCoordinator, ClientStore, CoordinatorError, OriginSession,
    PeerEpoch, PendingStatusQueries, ReconcileResult, SendLogRow, SendLogState,
    SettlementTransition, StatusQueryAnswer, StoreError, StoreIdentity, Terminal,
    UnrecordedSettlement,
};
use fed_core::{
    frame::{CallFrameKind, CallSurface, EffectRef, EffectStatusKind, FedFrame, FedHeader},
    identity::{DeviceKeypair, PublicKey},
    session::{
        call_frame_header, call_header, effect_status_result_header, exchange_hello, CloseReason,
        HelloParams, NegotiatedSession, OutboundFrame, SessionDriver, SessionEvent, SessionHandle,
        FEATURE_EFFECTS_V1,
    },
    transport::{initiate, respond},
};
use tokio::{
    runtime::Handle,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

const PEER: &str = "peer";
const ORIGIN_INCARNATION: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";
const PEER_INCARNATION: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9f";
const EPOCH: &str = "peer-ledger-epoch";
const GUARD: Duration = Duration::from_secs(30);
const ABSENCE: Duration = Duration::from_millis(100);

type Client = ClientCoordinator<MemoryStore>;

#[derive(Default)]
struct State {
    sequence: u64,
    catalog: u64,
    rows: BTreeMap<u64, (String, SendLogRow)>,
    poisoned: HashSet<(String, String)>,
    pins: HashSet<PublicKey>,
}

struct CommitPause {
    entered: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

struct MemoryStore {
    runtime: Handle,
    state: Mutex<State>,
    next_settlement_pause: Mutex<Option<CommitPause>>,
}

impl MemoryStore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            runtime: Handle::current(),
            state: Mutex::default(),
            next_settlement_pause: Mutex::default(),
        })
    }

    fn pause_settlement(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, observed) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        *self.next_settlement_pause.lock().unwrap() = Some(CommitPause { entered, resume });
        (observed, release)
    }

    fn settle(&self, effect: &EffectRef, state: SendLogState) -> SettlementTransition {
        let pause = self.next_settlement_pause.lock().unwrap().take();
        if let Some(CommitPause { entered, resume }) = pause {
            entered.send(()).unwrap();
            self.runtime.block_on(resume).unwrap();
        }
        let mut log = self.state.lock().unwrap();
        if let Some((_, row)) = log.rows.get_mut(&effect.seq) {
            if row.incarnation == effect.incarnation && matches!(row.state, SendLogState::Unsettled)
            {
                row.state = state;
                return SettlementTransition::Applied;
            }
        }
        SettlementTransition::Conflict
    }
}

impl ClientStore for MemoryStore {
    fn local_identity(&self) -> Result<StoreIdentity, StoreError> {
        // Block-on enters Tokio even when immediately ready; an inline call
        // from the current-thread async runtime would panic.
        self.runtime.block_on(async {
            Ok(StoreIdentity {
                incarnation: ORIGIN_INCARNATION.into(),
                ledger_epoch: "local-ledger-epoch".into(),
            })
        })
    }

    fn next_sequence(&self) -> Result<u64, StoreError> {
        let mut log = self.state.lock().unwrap();
        log.sequence += 1;
        Ok(log.sequence)
    }

    fn next_catalog_generation(&self) -> Result<u64, StoreError> {
        let mut log = self.state.lock().unwrap();
        log.catalog += 1;
        Ok(log.catalog)
    }

    fn record_intent(
        &self,
        peer: &PeerEpoch,
        effect: &EffectRef,
        _: &str,
        _: &str,
    ) -> Result<(), StoreError> {
        let old = self.state.lock().unwrap().rows.insert(
            effect.seq,
            (
                peer.fingerprint.clone(),
                SendLogRow {
                    incarnation: effect.incarnation.clone(),
                    seq: effect.seq,
                    peer_incarnation: Some(peer.incarnation.clone()),
                    peer_ledger_epoch: Some(peer.ledger_epoch.clone()),
                    state: SendLogState::Unsettled,
                },
            ),
        );
        assert!(old.is_none());
        Ok(())
    }

    fn effect(&self, effect: &EffectRef) -> Result<Option<SendLogRow>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rows
            .get(&effect.seq)
            .and_then(|(_, row)| (row.incarnation == effect.incarnation).then(|| row.clone())))
    }

    fn unsettled(&self, peer: &str) -> Result<Vec<SendLogRow>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rows
            .values()
            .filter(|(fp, row)| fp == peer && matches!(row.state, SendLogState::Unsettled))
            .map(|(_, row)| row.clone())
            .collect())
    }

    fn has_unsettled(&self, peer: &str) -> Result<bool, StoreError> {
        self.runtime
            .block_on(async { self.unsettled(peer).map(|rows| !rows.is_empty()) })
    }

    fn recorded_sentinel(&self, peer: &str, epoch: &str) -> Result<Option<EffectRef>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rows
            .values()
            .rev()
            .find_map(|(fp, row)| {
                (fp == peer
                    && row.peer_ledger_epoch.as_deref() == Some(epoch)
                    && matches!(row.state, SendLogState::Recorded { .. }))
                .then(|| row_effect(row))
            }))
    }

    fn settle_recorded(
        &self,
        effect: &EffectRef,
        kind: CallFrameKind,
        body: &[u8],
        binary: bool,
    ) -> Result<SettlementTransition, StoreError> {
        Ok(self.settle(
            effect,
            SendLogState::Recorded {
                kind: Some(kind.as_str().into()),
                body: Some(body.to_vec()),
                binary,
            },
        ))
    }

    fn settle_without_outcome(
        &self,
        effect: &EffectRef,
        state: UnrecordedSettlement,
    ) -> Result<SettlementTransition, StoreError> {
        Ok(self.settle(
            effect,
            match state {
                UnrecordedSettlement::NotSent => SendLogState::NotSent,
                UnrecordedSettlement::Ambiguous => SendLogState::Ambiguous,
            },
        ))
    }

    fn poison_epoch(&self, peer: &str, epoch: &str, _: &str) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap()
            .poisoned
            .insert((peer.into(), epoch.into()));
        Ok(())
    }

    fn is_epoch_poisoned(&self, peer: &str, epoch: &str) -> Result<bool, StoreError> {
        self.runtime.block_on(async {
            Ok(self
                .state
                .lock()
                .unwrap()
                .poisoned
                .contains(&(peer.into(), epoch.into())))
        })
    }

    fn settled_watermark(&self, peer: &str) -> Result<Option<EffectRef>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rows
            .values()
            .filter(|(fp, _)| fp == peer)
            .take_while(|(_, row)| !matches!(row.state, SendLogState::Unsettled))
            .last()
            .map(|(_, row)| row_effect(row)))
    }

    fn is_pinned(&self, peer: PublicKey) -> Result<bool, StoreError> {
        Ok(self.state.lock().unwrap().pins.contains(&peer))
    }

    fn is_tombstoned(&self, _: PublicKey) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn pin_peer(&self, peer: PublicKey) -> Result<(), StoreError> {
        self.state.lock().unwrap().pins.insert(peer);
        Ok(())
    }
}

fn row_effect(row: &SendLogRow) -> EffectRef {
    EffectRef {
        incarnation: row.incarnation.clone(),
        seq: row.seq,
    }
}

struct Wire {
    negotiated: NegotiatedSession,
    origin: SessionHandle,
    pending: PendingStatusQueries,
    terminals: mpsc::UnboundedReceiver<(EffectRef, Terminal)>,
    peer: SessionHandle,
    at_peer: mpsc::Receiver<SessionEvent>,
    peer_driver: JoinHandle<()>,
}

impl Wire {
    async fn connect(client: &Client, supports_effects: bool) -> Self {
        let (mut origin_stream, mut peer_stream) = tokio::io::duplex(1024 * 1024);
        let origin_key = Arc::new(DeviceKeypair::generate().unwrap());
        let peer_key = Arc::new(DeviceKeypair::generate().unwrap());
        let pins = [origin_key.public()];
        let (origin_noise, peer_noise) = tokio::join!(
            initiate(&mut origin_stream, origin_key, peer_key.public()),
            respond(&mut peer_stream, peer_key, &pins),
        );
        let (mut origin_noise, mut peer_noise) = (origin_noise.unwrap(), peer_noise.unwrap());
        let identity = client
            .store_call(ClientStore::local_identity)
            .await
            .unwrap();
        let local = hello(
            "origin",
            &identity.incarnation,
            &identity.ledger_epoch,
            true,
        );
        let remote = hello("peer", PEER_INCARNATION, EPOCH, supports_effects);
        let (origin_hello, peer_hello) = tokio::join!(
            exchange_hello(&mut origin_stream, &mut origin_noise, &local),
            exchange_hello(&mut peer_stream, &mut peer_noise, &remote),
        );
        let negotiated = origin_hello.unwrap();
        let (driver, origin, mut events) =
            SessionDriver::new(origin_stream, origin_noise, negotiated.clone(), local);
        client.start_driver(driver).unwrap();
        let (driver, peer, at_peer) =
            SessionDriver::new(peer_stream, peer_noise, peer_hello.unwrap(), remote);
        let peer_driver = tokio::spawn(driver.run());
        let pending = pending_status_queries();
        let route = Arc::clone(&pending);
        let (replies, terminals) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    SessionEvent::Frame(FedFrame {
                        header:
                            FedHeader::EffectStatusResult {
                                effect,
                                status,
                                k,
                                body_omitted,
                                ledger_complete,
                                ledger_epoch,
                            },
                        body,
                    }) => {
                        let answer = StatusQueryAnswer::from_wire(
                            status,
                            k,
                            body_omitted,
                            ledger_complete,
                            ledger_epoch,
                            body,
                        )
                        .unwrap();
                        route
                            .lock()
                            .await
                            .remove(&effect)
                            .unwrap()
                            .send(answer)
                            .unwrap();
                    }
                    SessionEvent::Frame(FedFrame {
                        header:
                            FedHeader::CallFrame {
                                effect,
                                kind,
                                binary,
                                last: true,
                                ..
                            },
                        body,
                    }) => {
                        replies
                            .send((effect, Terminal { kind, binary, body }))
                            .unwrap();
                    }
                    SessionEvent::Closed(_) => break,
                    _ => {}
                }
            }
            route.lock().await.clear();
        });
        Self {
            negotiated,
            origin,
            pending,
            terminals,
            peer,
            at_peer,
            peer_driver,
        }
    }

    fn spawn_install(
        &self,
        client: Arc<Client>,
    ) -> JoinHandle<Result<OriginSession, CoordinatorError>> {
        let (negotiated, origin, pending) = (
            self.negotiated.clone(),
            self.origin.clone(),
            Arc::clone(&self.pending),
        );
        tokio::spawn(async move {
            client
                .install_session(PEER.into(), &negotiated, origin, pending)
                .await
        })
    }

    async fn install(&self, client: &Client) -> OriginSession {
        timeout(
            GUARD,
            client.install_session(
                PEER.into(),
                &self.negotiated,
                self.origin.clone(),
                Arc::clone(&self.pending),
            ),
        )
        .await
        .unwrap()
        .unwrap()
    }

    async fn next_event(&mut self) -> SessionEvent {
        timeout(GUARD, self.at_peer.recv())
            .await
            .unwrap()
            .expect("peer event")
    }

    async fn expect_status(&mut self, expected: &EffectRef) {
        assert!(matches!(self.next_event().await,
            SessionEvent::Frame(FedFrame { header: FedHeader::EffectStatus { effect }, .. }) if effect == *expected));
    }

    async fn expect_call(&mut self, expected: &EffectRef, mutating: bool) {
        assert!(matches!(self.next_event().await,
            SessionEvent::Frame(FedFrame { header: FedHeader::Call { effect, mutating: Some(flag), .. }, .. })
            if effect == *expected && flag == mutating));
    }

    async fn status(&self, effect: &EffectRef, status: EffectStatusKind, complete: bool) {
        let kind = (status == EffectStatusKind::Recorded).then_some(CallFrameKind::Response);
        let body = kind.map_or_else(Vec::new, |_| vec![0xff, 0x00]);
        let header_json = effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            EPOCH,
            status,
            kind,
            false,
            complete,
        );
        timeout(GUARD, self.peer.send(OutboundFrame { header_json, body }))
            .await
            .unwrap()
            .unwrap();
    }

    async fn terminal(&mut self, effect: &EffectRef, terminal: Terminal) -> Terminal {
        let header_json = call_frame_header(
            &effect.incarnation,
            effect.seq,
            terminal.kind.as_str(),
            terminal.binary,
            true,
            false,
        );
        timeout(
            GUARD,
            self.peer.send(OutboundFrame {
                header_json,
                body: terminal.body.clone(),
            }),
        )
        .await
        .unwrap()
        .unwrap();
        let (received_effect, received) = timeout(GUARD, self.terminals.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received_effect, effect);
        assert_eq!(received, terminal);
        received
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.origin.fence();
        self.peer_driver.abort();
    }
}

fn hello(name: &str, incarnation: &str, epoch: &str, supports_effects: bool) -> HelloParams {
    HelloParams {
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        max_body_bytes: 1024 * 1024,
        max_in_flight: 64,
        keepalive_interval_ms: fed_core::profile::MAX_KEEPALIVE_MS,
        incarnation: incarnation.into(),
        ledger_epoch: epoch.into(),
        device_name: name.into(),
        features: supports_effects
            .then(|| FEATURE_EFFECTS_V1.to_owned())
            .into_iter()
            .collect(),
        connection_attempt_id: None,
    }
}

fn call(effect: &EffectRef, mutating: bool) -> OutboundFrame {
    OutboundFrame {
        header_json: call_header(
            &effect.incarnation,
            effect.seq,
            "remote",
            Some(&CallSurface::Tool),
            Some(mutating),
            None,
            1_000,
        ),
        body: br#"{"name":"run","arguments":{}}"#.to_vec(),
    }
}

fn busy() -> Terminal {
    Terminal {
        kind: CallFrameKind::Error,
        binary: false,
        body: br#"{"code":"fed_busy","message":"full"}"#.to_vec(),
    }
}

async fn start_mutation(
    client: &Client,
    session: &OriginSession,
    wire: &mut Wire,
) -> (EffectRef, cortexkit_fed_client::OriginMutation<MemoryStore>) {
    let mut mutation = timeout(
        GUARD,
        client.begin_mutation(session, "remote".into(), "run".into()),
    )
    .await
    .unwrap()
    .unwrap();
    let effect = mutation.effect().clone();
    let read = effect.clone();
    let row = client
        .store_call(move |store| store.effect(&read))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(row.state, SendLogState::Unsettled));
    assert_eq!(row.peer_ledger_epoch.as_deref(), Some(EPOCH));
    assert_eq!(row.peer_incarnation.as_deref(), Some(PEER_INCARNATION));
    mutation.send(call(&effect, true)).await.unwrap();
    wire.expect_call(&effect, true).await;
    (effect, mutation)
}

async fn row_state(client: &Client, effect: EffectRef) -> SendLogState {
    client
        .store_call(move |store| store.effect(&effect))
        .await
        .unwrap()
        .unwrap()
        .state
}

#[tokio::test]
async fn blocking_store_does_not_stall_session_reader_and_zero_dispatch_waits_for_commit() {
    let store = MemoryStore::new();
    let client = Client::new(Arc::clone(&store));
    let mut wire = Wire::connect(&client, true).await;
    let session = wire.install(&client).await;
    let (effect, mutation) = start_mutation(&client, &session, &mut wire).await;

    // A live zero-dispatch terminal is proof even if this epoch is poisoned.
    client
        .store_call(|store| store.poison_epoch(PEER, EPOCH, "test contradiction"))
        .await
        .unwrap();
    let terminal = wire.terminal(&effect, busy()).await;
    let (entered, release) = store.pause_settlement();
    let mut settling = tokio::spawn(mutation.settle_live(terminal.clone(), false));
    timeout(GUARD, entered).await.unwrap().unwrap();
    assert!(timeout(ABSENCE, &mut settling).await.is_err());
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Unsettled
    ));

    let pure = EffectRef {
        incarnation: ORIGIN_INCARNATION.into(),
        seq: 40,
    };
    client
        .send_pure(&session, call(&pure, false))
        .await
        .unwrap();
    wire.expect_call(&pure, false).await;
    let answer = Terminal {
        kind: CallFrameKind::Response,
        binary: true,
        body: vec![0xff, 0x00],
    };
    wire.terminal(&pure, answer).await;

    release.send(()).unwrap();
    assert_eq!(
        timeout(GUARD, settling).await.unwrap().unwrap().unwrap(),
        terminal
    );
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::NotSent
    ));
    client.shutdown().await;
}

#[tokio::test]
async fn shutdown_drains_detached_commit_before_handover_and_drop_does_not_wait() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut wire = Wire::connect(&client, true).await;
    let session = wire.install(&client).await;
    let (effect, mutation) = start_mutation(&client, &session, &mut wire).await;
    let reply = wire.terminal(&effect, busy()).await;
    let (entered, release) = store.pause_settlement();
    let settling = tokio::spawn(mutation.settle_live(reply, false));
    timeout(GUARD, entered).await.unwrap().unwrap();
    settling.abort();
    assert!(settling.await.unwrap_err().is_cancelled());

    let mut shutdown = tokio::spawn({
        let client = Arc::clone(&client);
        async move { client.shutdown().await }
    });
    assert!(timeout(ABSENCE, &mut shutdown).await.is_err());
    assert!(matches!(
        client.store_call(ClientStore::local_identity).await,
        Err(CoordinatorError::Stopped)
    ));
    release.send(()).unwrap();
    timeout(GUARD, shutdown).await.unwrap().unwrap();

    let reopened = Client::new(Arc::clone(&store));
    assert!(matches!(
        row_state(&reopened, effect).await,
        SendLogState::NotSent
    ));
    let mut wire = Wire::connect(&reopened, true).await;
    let session = wire.install(&reopened).await;
    let (effect, mutation) = start_mutation(&reopened, &session, &mut wire).await;
    let reply = wire.terminal(&effect, busy()).await;
    let (entered, release) = store.pause_settlement();
    let settling = tokio::spawn(mutation.settle_live(reply, false));
    timeout(GUARD, entered).await.unwrap().unwrap();

    // A watchdog releases the commit even if a blocking Drop starves this
    // executor. The boolean distinguishes that failure from a prompt Drop.
    let (dropped, observed) = std::sync::mpsc::channel();
    let watchdog = std::thread::spawn(move || {
        let prompt = observed.recv_timeout(GUARD).is_ok();
        release.send(()).unwrap();
        prompt
    });
    drop(reopened);
    dropped.send(()).ok();
    timeout(GUARD, settling).await.unwrap().unwrap().unwrap();
    assert!(watchdog.join().unwrap(), "Drop waited for a paused commit");
}

#[tokio::test]
async fn omitted_live_terminal_leaves_effect_for_recovery() {
    let client = Client::new(MemoryStore::new());
    let mut wire = Wire::connect(&client, true).await;
    let session = wire.install(&client).await;
    let (effect, mutation) = start_mutation(&client, &session, &mut wire).await;
    let omitted = Terminal {
        kind: CallFrameKind::Response,
        binary: false,
        body: Vec::new(),
    };
    assert!(matches!(
        mutation.settle_live(omitted, true).await,
        Err(CoordinatorError::NonSettling { code, .. }) if code == "fed_dispatch_ambiguous"
    ));
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Unsettled
    ));
    client.shutdown().await;
}

#[tokio::test]
async fn recovery_barrier_blocks_every_mutating_session_but_not_pure_calls() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut incumbent = Wire::connect(&client, true).await;
    let session = incumbent.install(&client).await;
    let (effect, mutation) = start_mutation(&client, &session, &mut incumbent).await;
    drop(mutation);

    let mut successor = Wire::connect(&client, true).await;
    let install = successor.spawn_install(Arc::clone(&client));
    successor.expect_status(&effect).await;
    let mut old_mutation = tokio::spawn({
        let (client, session) = (Arc::clone(&client), session.clone());
        async move {
            client
                .begin_mutation(&session, "remote".into(), "run".into())
                .await
        }
    });
    assert!(timeout(ABSENCE, &mut old_mutation).await.is_err());
    assert!(timeout(ABSENCE, successor.at_peer.recv()).await.is_err());
    assert!(timeout(ABSENCE, incumbent.at_peer.recv()).await.is_err());

    let pure = EffectRef {
        incarnation: ORIGIN_INCARNATION.into(),
        seq: 40,
    };
    client
        .send_pure(&session, call(&pure, false))
        .await
        .unwrap();
    incumbent.expect_call(&pure, false).await;
    successor
        .status(&effect, EffectStatusKind::Recorded, true)
        .await;
    let session = timeout(GUARD, install).await.unwrap().unwrap().unwrap();
    assert!(matches!(
        timeout(GUARD, old_mutation).await.unwrap().unwrap(),
        Err(CoordinatorError::SessionReplaced)
    ));
    assert!(matches!(row_state(&client, effect.clone()).await,
        SendLogState::Recorded { body: Some(body), binary: true, .. } if body == vec![0xff, 0x00]));
    let (next, next_mutation) = start_mutation(&client, &session, &mut successor).await;
    assert!(next.seq > effect.seq);
    drop(next_mutation);
    client.shutdown().await;
}

#[tokio::test]
async fn feature_stability_refuses_downgrade_then_recovers_on_compatible_hello() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut original = Wire::connect(&client, true).await;
    let session = original.install(&client).await;
    let (effect, mutation) = start_mutation(&client, &session, &mut original).await;
    drop(mutation);
    drop(original);

    let mut downgraded = Wire::connect(&client, false).await;
    let install = downgraded.spawn_install(Arc::clone(&client));
    assert!(matches!(downgraded.next_event().await,
        SessionEvent::Closed(CloseReason::PeerBye { code }) if code == "fed_feature_downgrade"));
    assert!(matches!(
        timeout(GUARD, install).await.unwrap().unwrap(),
        Err(CoordinatorError::FeatureDowngrade)
    ));
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Unsettled
    ));

    let mut compatible = Wire::connect(&client, true).await;
    let install = compatible.spawn_install(Arc::clone(&client));
    compatible.expect_status(&effect).await;
    let pure = EffectRef {
        incarnation: ORIGIN_INCARNATION.into(),
        seq: 40,
    };
    let mut pure_call = tokio::spawn({
        let client = Arc::clone(&client);
        let pure = pure.clone();
        async move {
            let session = install.await.unwrap().unwrap();
            client
                .send_pure(&session, call(&pure, false))
                .await
                .unwrap();
        }
    });
    assert!(timeout(ABSENCE, &mut pure_call).await.is_err());
    assert!(timeout(ABSENCE, compatible.at_peer.recv()).await.is_err());
    compatible
        .status(&effect, EffectStatusKind::NotFound, true)
        .await;
    compatible.expect_call(&pure, false).await;
    timeout(GUARD, pure_call).await.unwrap().unwrap();
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::NotSent
    ));
    client.shutdown().await;
}

#[tokio::test]
async fn durable_poison_survives_handover_and_fences_same_epoch_miss_and_watermark() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut original = Wire::connect(&client, true).await;
    let session = original.install(&client).await;
    let (sentinel, mutation) = start_mutation(&client, &session, &mut original).await;
    let terminal = original
        .terminal(
            &sentinel,
            Terminal {
                kind: CallFrameKind::Response,
                binary: true,
                body: vec![0xff, 0x00],
            },
        )
        .await;
    mutation.settle_live(terminal, false).await.unwrap();
    let (effect, mutation) = start_mutation(&client, &session, &mut original).await;
    drop(mutation);
    drop(original);

    let mut regression = Wire::connect(&client, true).await;
    let install = regression.spawn_install(Arc::clone(&client));
    regression.expect_status(&sentinel).await;
    regression
        .status(&sentinel, EffectStatusKind::NotFound, true)
        .await;
    regression.expect_status(&effect).await;
    assert!(client
        .store_call(|store| store.is_epoch_poisoned(PEER, EPOCH))
        .await
        .unwrap());
    client.shutdown().await;
    assert!(matches!(
        timeout(GUARD, install).await.unwrap().unwrap(),
        Err(CoordinatorError::Stopped)
    ));

    let reopened = Arc::new(Client::new(store));
    let mut reconnect = Wire::connect(&reopened, true).await;
    let install = reconnect.spawn_install(Arc::clone(&reopened));
    reconnect.expect_status(&sentinel).await;
    // This time the tripwire does not contradict the ledger; only the old,
    // durable poison can stop the complete miss from proving non-execution.
    reconnect
        .status(&sentinel, EffectStatusKind::Recorded, true)
        .await;
    reconnect.expect_status(&effect).await;
    reconnect
        .status(&effect, EffectStatusKind::NotFound, true)
        .await;
    assert!(matches!(
        timeout(GUARD, install).await.unwrap().unwrap(),
        Err(CoordinatorError::Recovery(ReconcileResult::Incomplete))
    ));
    assert!(matches!(
        row_state(&reopened, effect.clone()).await,
        SendLogState::Ambiguous
    ));
    assert_eq!(
        reopened
            .store_call(|store| store.settled_watermark(PEER))
            .await
            .unwrap(),
        Some(effect)
    );
    assert_eq!(
        reopened
            .confirmed_watermark(session.peer_epoch().clone())
            .await
            .unwrap(),
        None
    );
    reopened.shutdown().await;
}
