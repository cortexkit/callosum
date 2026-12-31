use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use cortexkit_fed_client::{
    pending_status_queries, AppliedCatalog, AppliedModule, AppliedOperation, AppliedTool,
    ChangeOrder, ClientCoordinator, ClientStore, CoordinatorError, LeafSessionError,
    MutationVerdict, OperationDelivery, OperationKind, OriginCallError, OriginRequest,
    OriginSession, PeerEpoch, PendingStatusQueries, ReconcileResult, SendLogRow, SendLogState,
    SettlementTransition, StatusQueryAnswer, StoreError, StoreIdentity, Terminal,
    ToolExecutionMode, UnknownCause, UnrecordedSettlement, WatchError,
};
use fed_core::{
    cpair::MachineId,
    frame::{
        encode_frame, CallFrameKind, CallSurface, EffectRef, EffectStatusKind, FedFrame, FedHeader,
        FrameAssembler,
    },
    identity::{DeviceKeypair, PublicKey},
    session::{
        call_frame_header, call_header, catalog_header, effect_status_result_header, encode_hello,
        exchange_hello, CloseReason, HelloParams, NegotiatedSession, OutboundFrame, SessionDriver,
        SessionEvent, SessionHandle, FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2,
        FEATURE_FRAMED_CALLS_V1, FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1,
    },
    transport::{initiate, respond, NoiseSession},
};
use futures_util::{FutureExt, StreamExt};
use tokio::{
    io::DuplexStream,
    runtime::Handle,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

#[path = "added_computer.rs"]
mod added_computer;
#[path = "approvals.rs"]
mod approvals;
#[path = "arriving_answers.rs"]
mod arriving_answers;
#[path = "dial/check_now.rs"]
mod check_now;
#[path = "dial/contradiction.rs"]
mod contradiction;
#[path = "dial/ordinary.rs"]
mod dial_ordinary;
#[path = "earlier_starts.rs"]
mod earlier_starts;
#[path = "late_changes.rs"]
mod late_changes;
#[path = "dial/leave_computer.rs"]
mod leave_computer;
#[path = "qr_pairing.rs"]
mod qr_pairing;
#[path = "dial/racing.rs"]
mod racing;
#[path = "remote_pairing/device.rs"]
mod remote_pairing_device;
#[path = "dial/routed.rs"]
mod routed;
#[path = "control/scripted_cloud.rs"]
mod scripted_cloud;
#[path = "session_proof.rs"]
mod session_proof;
#[path = "several_changes.rs"]
mod several_changes;
#[path = "dial/status.rs"]
mod status;
#[path = "still_running.rs"]
mod still_running;
#[path = "store_rules/mod.rs"]
mod store_rules;
#[path = "verdicts.rs"]
mod verdicts;
#[path = "watches.rs"]
mod watches;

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
    poison_failures: usize,
    recorded_settlement_failures: usize,
    pins: HashSet<PublicKey>,
    machine_ids: BTreeMap<PublicKey, MachineId>,
    registry: BTreeMap<(String, PublicKey), fed_core::rdv::RegistryRow>,
    registry_commits: usize,
    /// The lineage number of each removal, by key and revocation number.
    /// `None` is a final removal.
    tombstones: BTreeMap<(PublicKey, u64), Option<u64>>,
    /// The highest lineage number of a new enrollment after a removal.
    reenrolled: HashMap<PublicKey, u64>,
    tombstone_lookup_failed: bool,
    /// How often an admission check has asked whether a device was removed.
    removal_lookups: usize,
    pairing: HashMap<PublicKey, cortexkit_fed_client::remote_pairing::PairingRecord>,
    /// What earlier incarnations of this store have settled, for any computer.
    earlier: Vec<EffectRef>,
    /// Each number that was given out and each change that was saved.
    journal: Vec<(Step, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Number,
    Save,
}

/// What a store does right after it has saved a change.
#[derive(Clone, Copy, Debug)]
enum AfterSave {
    ReportsAnError,
    Panics,
}

impl State {
    fn is_removed(&self, peer: PublicKey) -> bool {
        let reenrolled = self.reenrolled.get(&peer);
        self.tombstones.iter().any(|((removed, _), lineage)| {
            *removed == peer && (lineage.is_none() || reenrolled <= lineage.as_ref())
        })
    }

    fn remove_for_good(&mut self, peer: PublicKey) {
        self.tombstones.insert((peer, 0), None);
    }
}

struct CommitPause {
    entered: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

struct MemoryStore<const MACHINE_IDS: bool = true> {
    runtime: Handle,
    state: Mutex<State>,
    next_settlement_pause: Mutex<Option<CommitPause>>,
    next_intent_pause: Mutex<Option<CommitPause>>,
    next_sequence_pause: Mutex<Option<CommitPause>>,
    next_pair_consume_pause: Mutex<Option<CommitPause>>,
    next_pair_match_pause: Mutex<Option<CommitPause>>,
    next_pair_commit_pause: Mutex<Option<CommitPause>>,
    next_intent_fault: Mutex<Option<AfterSave>>,
    /// Makes the next pin write fail with a backend error.
    fail_next_pair_commit: std::sync::atomic::AtomicBool,
}

impl MemoryStore {
    fn new() -> Arc<Self> {
        Self::make()
    }

    fn pause_settlement(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        Self::pause_commit(&self.next_settlement_pause)
    }

    fn pause_commit(
        slot: &Mutex<Option<CommitPause>>,
    ) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, observed) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        *slot.lock().unwrap() = Some(CommitPause { entered, resume });
        (observed, release)
    }
}

impl<const MACHINE_IDS: bool> MemoryStore<MACHINE_IDS> {
    fn make() -> Arc<Self> {
        Arc::new(Self {
            runtime: Handle::current(),
            state: Mutex::default(),
            next_settlement_pause: Mutex::default(),
            next_intent_pause: Mutex::default(),
            next_sequence_pause: Mutex::default(),
            next_pair_consume_pause: Mutex::default(),
            next_pair_match_pause: Mutex::default(),
            next_pair_commit_pause: Mutex::default(),
            next_intent_fault: Mutex::default(),
            fail_next_pair_commit: Default::default(),
        })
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

impl<const MACHINE_IDS: bool> ClientStore for MemoryStore<MACHINE_IDS> {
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
        let pause = self.next_sequence_pause.lock().unwrap().take();
        if let Some(CommitPause { entered, resume }) = pause {
            entered.send(()).unwrap();
            self.runtime.block_on(resume).unwrap();
        }
        let mut log = self.state.lock().unwrap();
        log.sequence += 1;
        let number = log.sequence;
        log.journal.push((Step::Number, number));
        Ok(number)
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
        let pause = self.next_intent_pause.lock().unwrap().take();
        if let Some(CommitPause { entered, resume }) = pause {
            entered.send(()).unwrap();
            self.runtime.block_on(resume).unwrap();
        }
        let mut log = self.state.lock().unwrap();
        log.journal.push((Step::Save, effect.seq));
        let old = log.rows.insert(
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
        drop(log);
        assert!(old.is_none());
        let fault = self.next_intent_fault.lock().unwrap().take();
        match fault {
            Some(AfterSave::ReportsAnError) => Err(StoreError::Backend(
                "injected error after the commit".into(),
            )),
            Some(AfterSave::Panics) => panic!("injected panic after the commit"),
            None => Ok(()),
        }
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
        {
            let mut log = self.state.lock().unwrap();
            if log.recorded_settlement_failures != 0 {
                log.recorded_settlement_failures -= 1;
                return Err(StoreError::Backend(
                    "injected recorded settlement failure".into(),
                ));
            }
        }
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
        let mut state = self.state.lock().unwrap();
        if state.poison_failures != 0 {
            state.poison_failures -= 1;
            return Err(StoreError::Backend("injected poison write failure".into()));
        }
        state.poisoned.insert((peer.into(), epoch.into()));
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

    fn earlier_watermarks(&self, _peer: &str) -> Result<Vec<EffectRef>, StoreError> {
        Ok(self.state.lock().unwrap().earlier.clone())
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

    fn peer_machine_id(&self, peer: PublicKey) -> Result<Option<MachineId>, StoreError> {
        let state = self.state.lock().unwrap();
        Ok(state
            .machine_ids
            .get(&peer)
            .copied()
            .filter(|_| state.pins.contains(&peer) && !state.is_removed(peer)))
    }

    fn keep_first_machine_id(&self, peer: PublicKey, id: &MachineId) -> Result<(), StoreError> {
        let mut state = self.state.lock().unwrap();
        if state.pins.contains(&peer) {
            state.machine_ids.entry(peer).or_insert(*id);
        }
        Ok(())
    }

    fn is_tombstoned(&self, peer: PublicKey) -> Result<bool, StoreError> {
        let mut state = self.state.lock().unwrap();
        state.removal_lookups += 1;
        if state.tombstone_lookup_failed {
            return Err(StoreError::Unsupported);
        }
        Ok(state.is_removed(peer))
    }

    fn pin_peer(&self, peer: PublicKey) -> Result<(), StoreError> {
        if self
            .fail_next_pair_commit
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Backend("injected pin write failure".into()));
        }
        self.state.lock().unwrap().pins.insert(peer);
        Ok(())
    }
}

fn effect_with(effect: &EffectRef, seq: u64) -> EffectRef {
    EffectRef {
        seq,
        ..effect.clone()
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
    origin_route: Arc<Mutex<Option<OriginSession>>>,
    catalogs: mpsc::UnboundedReceiver<bool>,
}

impl Wire {
    async fn connect(client: &Client, supports_effects: bool) -> Self {
        Self::connect_with(client, supports_effects, None).await
    }

    async fn connect_origin(client: &Client, supports_effects: bool, framed: bool) -> Self {
        Self::connect_with(client, supports_effects, Some(framed)).await
    }

    async fn connect_with(client: &Client, supports_effects: bool, framing: Option<bool>) -> Self {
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
        let mut local = hello(
            "origin",
            &identity.incarnation,
            &identity.ledger_epoch,
            true,
        );
        let mut remote = hello("peer", PEER_INCARNATION, EPOCH, supports_effects);
        if let Some(framed) = framing {
            local
                .features
                .extend([FEATURE_MGMT_V1, FEATURE_FRAMED_CALLS_V1].map(str::to_owned));
            remote.features.push(FEATURE_MGMT_V1.to_owned());
            if framed {
                remote.features.push(FEATURE_FRAMED_CALLS_V1.to_owned());
            }
        }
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
        let origin_route: Arc<Mutex<Option<OriginSession>>> = Arc::default();
        let origin_reader = Arc::clone(&origin_route);
        let (applied, catalogs) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    SessionEvent::CatalogFrame {
                        frame:
                            FedFrame {
                                header: FedHeader::Catalog { generation },
                                body,
                            },
                        ..
                    } => {
                        if let Some(session) = origin_reader.lock().unwrap().as_ref() {
                            applied
                                .send(session.apply_catalog(generation, &body).unwrap())
                                .unwrap();
                        }
                    }
                    SessionEvent::Frame(frame)
                        if matches!(frame.header, FedHeader::CallFrame { .. })
                            && origin_reader.lock().unwrap().is_some() =>
                    {
                        origin_reader
                            .lock()
                            .unwrap()
                            .as_ref()
                            .unwrap()
                            .route_call_reply(frame);
                    }
                    SessionEvent::Frame(FedFrame {
                        header:
                            FedHeader::EffectStatusResult {
                                effect,
                                status,
                                k,
                                body_omitted,
                                ledger_complete,
                                running,
                                ledger_epoch,
                            },
                        body,
                    }) => {
                        let answer = StatusQueryAnswer::from_wire(
                            status,
                            k,
                            body_omitted,
                            ledger_complete,
                            running,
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
            if let Some(session) = origin_reader.lock().unwrap().take() {
                session.close();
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
            origin_route,
            catalogs,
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
        self.write_terminal(effect, &terminal).await;
        let (received_effect, received) = timeout(GUARD, self.terminals.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received_effect, effect);
        assert_eq!(received, terminal);
        received
    }

    async fn write_terminal(&self, effect: &EffectRef, terminal: &Terminal) {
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
        quantum_safe_link: true,
        app_version: None,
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
) -> (EffectRef, crate::coordinator::OriginMutation<MemoryStore>) {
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
        (terminal, MutationVerdict::DidNotRun)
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
async fn recovery_barrier_blocks_changes_on_every_session_until_it_is_through() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut incumbent = Wire::connect(&client, true).await;
    let session = incumbent.install(&client).await;
    let (effect, mutation) = start_mutation(&client, &session, &mut incumbent).await;
    drop(mutation);

    let mut successor = Wire::connect(&client, true).await;
    let install = successor.spawn_install(Arc::clone(&client));
    successor.expect_status(&effect).await;
    let old_mutation = || client.begin_mutation(&session, "remote".into(), "run".into());
    assert!(matches!(
        timeout(ABSENCE, old_mutation()).await.unwrap(),
        Err(CoordinatorError::RecoveryRequired)
    ));
    assert!(timeout(ABSENCE, successor.at_peer.recv()).await.is_err());

    successor
        .status(&effect, EffectStatusKind::Recorded, true)
        .await;
    let successor_session = timeout(GUARD, install).await.unwrap().unwrap().unwrap();
    assert!(matches!(
        timeout(GUARD, old_mutation()).await.unwrap(),
        Err(CoordinatorError::SessionReplaced)
    ));
    assert!(matches!(row_state(&client, effect.clone()).await,
        SendLogState::Recorded { body: Some(body), binary: true, .. } if body == vec![0xff, 0x00]));
    let (next, next_mutation) = start_mutation(&client, &successor_session, &mut successor).await;
    assert!(next.seq > effect.seq);
    drop(next_mutation);
    client.shutdown().await;
}

#[tokio::test]
async fn an_installation_ends_the_previous_session_before_its_first_question() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect(&client, true).await;
    let incumbent = wire.install(&client).await;
    let (effect, mutation) = start_mutation(&client, &incumbent, &mut wire).await;
    mutation
        .settle_live(
            Terminal {
                kind: CallFrameKind::Response,
                binary: false,
                body: b"{}".to_vec(),
            },
            false,
        )
        .await
        .unwrap();

    let mut successor = Wire::connect(&client, true).await;
    let install = successor.spawn_install(Arc::clone(&client));
    successor.expect_status(&effect).await;
    // Whatever the previous session still sent could make the answer untrue.
    let late = call(&effect_with(&effect, 40), false);
    assert!(matches!(
        client.send_pure(&incumbent, late).await,
        Err(CoordinatorError::Send(_))
    ));
    successor.peer.fence();
    assert!(timeout(GUARD, install).await.unwrap().unwrap().is_err());

    // The failed installation doesn't bring it back, and the next one works.
    assert!(matches!(
        client
            .begin_mutation(&incumbent, "remote".into(), "run".into())
            .await,
        Err(CoordinatorError::Recovery(ReconcileResult::SessionClosed))
    ));
    let mut next = Wire::connect(&client, true).await;
    let install = next.spawn_install(Arc::clone(&client));
    next.expect_status(&effect).await;
    next.status(&effect, EffectStatusKind::Recorded, true).await;
    let session = timeout(GUARD, install).await.unwrap().unwrap().unwrap();
    let (later, mutation) = start_mutation(&client, &session, &mut next).await;
    assert_eq!(later.seq, effect.seq + 1);
    drop(mutation);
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
async fn durable_poison_survives_handover_and_keeps_same_epoch_miss_unknown_without_watermark() {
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
    // The recorded change is not asked about again. Only the durable poison can
    // stop the complete miss from proving non-execution.
    reconnect.expect_status(&effect).await;
    reconnect
        .status(&effect, EffectStatusKind::NotFound, true)
        .await;
    assert!(timeout(GUARD, install).await.unwrap().unwrap().is_ok());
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

#[tokio::test]
async fn failed_poison_write_is_retried_before_trusting_the_same_epoch() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut original = Wire::connect(&client, true).await;
    let session = original.install(&client).await;
    let (sentinel, mutation) = start_mutation(&client, &session, &mut original).await;
    mutation
        .settle_live(
            Terminal {
                kind: CallFrameKind::Response,
                binary: false,
                body: b"{}".to_vec(),
            },
            false,
        )
        .await
        .unwrap();
    drop(original);
    store.state.lock().unwrap().poison_failures = 2;

    let mut contradiction = Wire::connect(&client, true).await;
    let pass = contradiction.spawn_install(Arc::clone(&client));
    contradiction.expect_status(&sentinel).await;
    contradiction
        .status(&sentinel, EffectStatusKind::NotFound, true)
        .await;
    assert!(matches!(
        timeout(GUARD, pass).await.unwrap().unwrap(),
        Err(CoordinatorError::Recovery(ReconcileResult::Incomplete))
    ));
    drop(contradiction);

    let mut retry = Wire::connect(&client, true).await;
    let mut pass = retry.spawn_install(Arc::clone(&client));
    let result = timeout(GUARD, async {
        tokio::select! {
            biased;
            result = &mut pass => result,
            event = retry.at_peer.recv() => {
                if let Some(SessionEvent::Frame(FedFrame {
                    header: FedHeader::EffectStatus { effect }, ..
                })) = event {
                    assert_eq!(effect, sentinel);
                    retry.status(&sentinel, EffectStatusKind::Recorded, true).await;
                }
                pass.await
            }
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        matches!(
            result,
            Err(CoordinatorError::Recovery(ReconcileResult::Incomplete))
        ),
        "a plausible reply must not clear a pending poison alarm"
    );
    assert_eq!(store.state.lock().unwrap().poison_failures, 0);
    drop(retry);

    let retry = Wire::connect(&client, true).await;
    // The session opens only once the poison is durable.
    retry.install(&client).await;
    assert!(store
        .state
        .lock()
        .unwrap()
        .poisoned
        .contains(&(PEER.into(), EPOCH.into())));
    client.shutdown().await;
}

const ORIGIN_DEADLINE_MS: u64 = 30_000;
const CHUNK_HEAD: &[u8] = br#"{ "method": "upload.chunk", "params": {} }"#;
const PAYLOAD: &[u8] = &[0x00, 0xff, 0x7f];

impl Wire {
    async fn install_origin(&self, client: &Client) -> OriginSession {
        let session = self.install(client).await;
        *self.origin_route.lock().unwrap() = Some(session.clone());
        session
    }

    async fn catalog(&mut self, generation: u64, kind: &str) -> bool {
        let body = serde_json::to_vec(&serde_json::json!({"modules": [{
            "module_id": "remote", "module_version": "1", "concurrency": "serial",
            "tools": [{"name": "invoke", "execution_mode": "unfenceable"}],
            "management": {"operations": [
                {"name": "upload.chunk", "kind": kind, "payload": {"max_bytes": 3}},
                {"name": "plain", "kind": "query"}
            ]}
        }]}))
        .unwrap();
        timeout(
            GUARD,
            self.peer.send(OutboundFrame {
                header_json: catalog_header(generation),
                body,
            }),
        )
        .await
        .unwrap()
        .unwrap();
        timeout(GUARD, self.catalogs.recv()).await.unwrap().unwrap()
    }

    async fn no_write(&mut self) {
        assert!(timeout(ABSENCE, self.at_peer.recv()).await.is_err());
    }

    async fn chunk(&mut self, mutating: bool) -> EffectRef {
        let SessionEvent::Frame(FedFrame {
            header:
                FedHeader::Call {
                    effect,
                    framed: true,
                    surface: CallSurface::Management,
                    module,
                    mutating: Some(flag),
                    ..
                },
            body,
        }) = self.next_event().await
        else {
            panic!("expected framed management call")
        };
        assert_eq!(module, "remote");
        assert_eq!(flag, mutating);
        // The peer sees the provided head byte-for-byte, not re-serialized JSON.
        assert_eq!(&body[..4], &(CHUNK_HEAD.len() as u32).to_be_bytes());
        assert_eq!(&body[4..4 + CHUNK_HEAD.len()], CHUNK_HEAD);
        assert_eq!(&body[4 + CHUNK_HEAD.len()..], PAYLOAD);
        effect
    }
}

async fn unary_chunk(
    client: &Client,
    session: &OriginSession,
) -> Result<Terminal, OriginCallError> {
    client
        .call_unary(
            session,
            "remote",
            CallSurface::Management,
            CHUNK_HEAD.to_vec(),
            ORIGIN_DEADLINE_MS,
        )
        .await
}

fn unknown_cause(error: &OriginCallError) -> UnknownCause {
    match error {
        OriginCallError::OutcomeUnknown { cause, .. } => *cause,
        other => panic!("the outcome is known: {other:?}"),
    }
}

/// One change after the other.
fn in_turn() -> ChangeOrder {
    ChangeOrder::InTurn(String::new())
}

fn framed_chunk() -> OriginRequest {
    OriginRequest::Framed {
        head: CHUNK_HEAD.to_vec(),
        payload: PAYLOAD.to_vec(),
    }
}

#[tokio::test]
async fn origin_call_classification_refuses_mutating_pure_paths_and_sends_unlisted_as_changes() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    assert!(matches!(
        unary_chunk(&client, &session).await,
        Err(OriginCallError::MutationRequired)
    ));
    assert!(matches!(
        client
            .call_framed(
                &session,
                "remote",
                CHUNK_HEAD.to_vec(),
                PAYLOAD.to_vec(),
                ORIGIN_DEADLINE_MS
            )
            .await,
        Err(OriginCallError::MutationRequired)
    ));
    assert!(matches!(
        client
            .call_unary(
                &session,
                "remote",
                CallSurface::Tool,
                br#"{"name":"invoke","arguments":{}}"#.to_vec(),
                ORIGIN_DEADLINE_MS
            )
            .await,
        Err(OriginCallError::MutationRequired)
    ));
    // A name the snapshot doesn't list may be a change the snapshot has not
    // caught up with, so the pure entry point refuses it before anything is
    // logged or written.
    let unlisted = br#"{"method":"unlisted","params":{}}"#;
    assert!(matches!(
        client
            .call_unary(
                &session,
                "remote",
                CallSurface::Management,
                unlisted.to_vec(),
                ORIGIN_DEADLINE_MS,
            )
            .await,
        Err(OriginCallError::MutationRequired)
    ));
    assert!(store.state.lock().unwrap().rows.is_empty());
    wire.no_write().await;

    // The mutating entry point sends it as a logged change request.
    let pending = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .call_mutating(
                    &session,
                    "remote",
                    OriginRequest::Unary {
                        surface: CallSurface::Management,
                        body: unlisted.to_vec(),
                    },
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    let SessionEvent::Frame(FedFrame {
        header:
            FedHeader::Call {
                effect,
                mutating: Some(true),
                framed: false,
                ..
            },
        body,
    }) = wire.next_event().await
    else {
        panic!("expected an unlisted name to go out as a change request")
    };
    assert_eq!(body, unlisted);
    assert!(matches!(
        store.state.lock().unwrap().rows[&effect.seq].1.state,
        SendLogState::Unsettled
    ));
    let refused = Terminal {
        kind: CallFrameKind::Error,
        binary: false,
        body: br#"{ "code": "fed_not_exposed", "message": "not exposed" }"#.to_vec(),
    };
    wire.write_terminal(&effect, &refused).await;
    assert_eq!(
        timeout(GUARD, pending).await.unwrap().unwrap().unwrap(),
        refused
    );
    assert!(matches!(
        store.state.lock().unwrap().rows[&effect.seq].1.state,
        SendLogState::NotSent
    ));
}

#[tokio::test]
async fn origin_call_stale_snapshot_never_changes_modes_or_makes_successor_ready() {
    let client = Client::new(MemoryStore::new());
    let mut first = Wire::connect_origin(&client, true, true).await;
    let session = first.install_origin(&client).await;
    assert!(first.catalog(1, "query").await);
    assert!(first.catalog(3, "mutate").await);
    assert!(!first.catalog(2, "query").await);
    assert!(matches!(
        unary_chunk(&client, &session).await,
        Err(OriginCallError::MutationRequired)
    ));
    first.no_write().await;
    assert!(first.catalog(4, "query").await);
    session.close();
    drop(session);
    drop(first);

    let mut second = Wire::connect_origin(&client, true, true).await;
    let successor = second.install_origin(&client).await;
    assert!(matches!(
        unary_chunk(&client, &successor).await,
        Err(OriginCallError::CatalogNotReady)
    ));
    assert!(!second.catalog(4, "query").await);
    assert!(matches!(
        unary_chunk(&client, &successor).await,
        Err(OriginCallError::CatalogNotReady)
    ));
    second.no_write().await;
    assert!(second.catalog(5, "mutate").await);
    assert!(matches!(
        unary_chunk(&client, &successor).await,
        Err(OriginCallError::MutationRequired)
    ));
    second.no_write().await;
}

#[tokio::test]
async fn origin_call_framed_mutation_waits_for_intent_and_settlement_acknowledgments() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let (started, commit) = MemoryStore::pause_commit(&store.next_intent_pause);
    let mut pending = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .call_mutating_with_verdict(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    timeout(GUARD, started).await.unwrap().unwrap();
    wire.no_write().await;
    assert!(store.state.lock().unwrap().rows.is_empty());
    commit.send(()).unwrap();
    let effect = wire.chunk(true).await;
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Unsettled
    ));

    let (started, commit) = store.pause_settlement();
    let terminal = Terminal {
        kind: CallFrameKind::Response,
        binary: true,
        body: vec![0xff, 0x00],
    };
    wire.write_terminal(&effect, &terminal).await;
    timeout(GUARD, started).await.unwrap().unwrap();
    assert!(timeout(ABSENCE, &mut pending).await.is_err());
    commit.send(()).unwrap();
    assert_eq!(
        timeout(GUARD, pending).await.unwrap().unwrap().unwrap(),
        (terminal.clone(), MutationVerdict::Ran)
    );
    assert!(
        matches!(row_state(&client, effect.clone()).await, SendLogState::Recorded { kind, body, binary: true }
        if kind.as_deref() == Some("response") && body.as_deref() == Some(terminal.body.as_slice()))
    );
}

#[tokio::test]
async fn cancelled_before_enqueue_during_intent_write_keeps_live_mutations_usable() {
    assert_cancelled_before_enqueue(false).await;
}

#[tokio::test]
async fn cancelled_before_enqueue_on_full_writer_keeps_live_mutations_usable() {
    assert_cancelled_before_enqueue(true).await;
}

async fn assert_cancelled_before_enqueue(full_writer: bool) {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let handle = wire.origin.clone();
    let mut slots = Vec::new();
    let pause = if full_writer {
        while let Some(slot) = tokio::task::unconstrained(handle.reserve_send()).now_or_never() {
            slots.push(slot.unwrap());
        }
        assert!(!slots.is_empty());
        None
    } else {
        Some(MemoryStore::pause_commit(&store.next_intent_pause))
    };
    let call = || {
        let client = Arc::clone(&client);
        let session = session.clone();
        tokio::spawn(async move {
            client
                .call_mutating(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        })
    };
    let first = call();
    let commit = match pause {
        Some((started, commit)) => {
            timeout(GUARD, started).await.unwrap().unwrap();
            Some(commit)
        }
        None => {
            timeout(GUARD, async {
                while !session.a_change_is_sending() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            None
        }
    };
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    if let Some(commit) = commit {
        commit.send(()).unwrap();
    }
    drop(slots);

    let mut second = call();
    let effect = timeout(GUARD, async {
        tokio::select! {
            effect = wire.chunk(true) => effect,
            result = &mut second => panic!("second mutation failed before queueing: {result:?}"),
        }
    })
    .await
    .unwrap();
    if full_writer {
        assert_eq!(effect.seq, 1, "waiting for room uses up no number");
    } else {
        assert_eq!(effect.seq, 2, "only the second mutation may reach the peer");
        assert!(matches!(
            row_state(&client, effect_with(&effect, 1)).await,
            SendLogState::NotSent
        ));
    }
    wire.write_terminal(&effect, &busy()).await;
    assert_eq!(
        timeout(GUARD, second).await.unwrap().unwrap().unwrap(),
        busy()
    );
}

#[tokio::test]
async fn origin_call_rechecks_catalog_after_intent_before_enqueueing() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let (started, commit) = MemoryStore::pause_commit(&store.next_intent_pause);
    let pending = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .call_mutating(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    timeout(GUARD, started).await.unwrap().unwrap();
    assert!(wire.catalog(2, "query").await);
    commit.send(()).unwrap();
    assert!(matches!(
        timeout(GUARD, pending).await.unwrap().unwrap(),
        Err(OriginCallError::NotMutating)
    ));
    wire.no_write().await;
    let state = store.state.lock().unwrap();
    assert_eq!(state.rows.len(), 1);
    assert!(matches!(state.rows[&1].1.state, SendLogState::NotSent));
}

#[tokio::test]
async fn origin_call_framed_pure_replies_keep_binary_and_json_bytes_unchanged() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "query").await);
    for (binary, body) in [
        (true, vec![0xff, 0x00]),
        (false, br#"{ "ok" : true }"#.to_vec()),
    ] {
        let pending = tokio::spawn({
            let client = Arc::clone(&client);
            let session = session.clone();
            async move {
                client
                    .call_framed(
                        &session,
                        "remote",
                        CHUNK_HEAD.to_vec(),
                        PAYLOAD.to_vec(),
                        ORIGIN_DEADLINE_MS,
                    )
                    .await
            }
        });
        let effect = wire.chunk(false).await;
        let terminal = Terminal {
            kind: CallFrameKind::Response,
            binary,
            body,
        };
        wire.write_terminal(&effect, &terminal).await;
        assert_eq!(
            timeout(GUARD, pending).await.unwrap().unwrap().unwrap(),
            terminal
        );
    }
}

#[tokio::test]
async fn lost_written_pure_call_carries_effect_tag() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "query").await);
    let call = spawn_leaf_pure_call(&client, &session);
    let effect = wire.chunk(false).await;
    wire.peer.fence();
    let sent = timeout(GUARD, call).await.unwrap().unwrap().unwrap_err();
    let unsent = unary_chunk(&client, &session).await.unwrap_err();
    assert!(matches!(unsent, OriginCallError::SessionClosed));
    assert_eq!(unknown_cause(&sent), UnknownCause::ConnectionEnded);
    let target = cause_test_computer();
    let cause = sent.cause(&target).unwrap();
    assert_eq!(cause.code, "connection_lost");
    assert!(cause.started.is_none());
    assert_eq!(
        unsent
            .cause(&target)
            .unwrap()
            .started
            .as_ref()
            .map(fed_core::causes::Started::as_str),
        Some("no")
    );
    assert!(
        sent.to_string()
            .ends_with(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
        "{sent}"
    );
    client.shutdown().await;
}

fn cause_test_computer() -> crate::CauseTarget<'static> {
    crate::CauseTarget::new("11111111111111111111111111111111", Some("Work computer"))
}

fn spawn_leaf_pure_call(
    client: &Arc<Client>,
    session: &OriginSession,
) -> JoinHandle<Result<Terminal, OriginCallError>> {
    let (client, session) = (Arc::clone(client), session.clone());
    tokio::spawn(async move {
        client
            .call_framed(
                &session,
                "remote",
                CHUNK_HEAD.to_vec(),
                PAYLOAD.to_vec(),
                ORIGIN_DEADLINE_MS,
            )
            .await
    })
}

async fn expect_call_cancel(wire: &mut Wire, effect: &EffectRef) {
    assert!(
        matches!(wire.next_event().await, SessionEvent::Frame(FedFrame {
        header: FedHeader::CallCancel { effect: cancelled }, ..
    }) if cancelled == *effect)
    );
}

#[tokio::test]
async fn dropped_leaf_call_pure_sends_cancel() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "query").await);
    let call = spawn_leaf_pure_call(&client, &session);
    let effect = wire.chunk(false).await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    expect_call_cancel(&mut wire, &effect).await;
    wire.no_write().await;
    client.shutdown().await;
}

#[tokio::test]
async fn dropped_leaf_call_mutation_settles_late_terminal() {
    assert_dropped_mutation_lifecycle(true).await;
}

#[tokio::test]
async fn dropped_leaf_call_mutation_without_a_status_answer_ends_the_session() {
    assert_dropped_mutation_lifecycle(false).await;
}

async fn assert_dropped_mutation_lifecycle(late_terminal: bool) {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let call = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            let deadline = if late_terminal {
                ORIGIN_DEADLINE_MS
            } else {
                1000
            };
            client
                .call_mutating(&session, "remote", framed_chunk(), in_turn(), deadline)
                .await
        }
    });
    let effect = wire.chunk(true).await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    expect_call_cancel(&mut wire, &effect).await;
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Unsettled
    ));
    if late_terminal {
        wire.write_terminal(
            &effect,
            &Terminal {
                kind: CallFrameKind::Response,
                binary: true,
                body: vec![0xff],
            },
        )
        .await;
        timeout(GUARD, async {
            loop {
                if let SendLogState::Recorded { body, binary, .. } =
                    row_state(&client, effect.clone()).await
                {
                    assert_eq!(body.as_deref(), Some([0xff].as_slice()));
                    assert!(binary);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("late terminal did not settle");
        wire.no_write().await;
    } else {
        // The change is asked about on its session first. Unanswered, the
        // question ends the session. The paused clock passes that wait.
        tokio::time::pause();
        wire.expect_status(&effect).await;
        assert!(matches!(wire.next_event().await, SessionEvent::Closed(_)));
        tokio::time::resume();
        let mut successor = Wire::connect_origin(&client, true, true).await;
        let pass = successor.spawn_install(Arc::clone(&client));
        successor.expect_status(&effect).await;
        successor
            .status(&effect, EffectStatusKind::Recorded, false)
            .await;
        assert!(timeout(GUARD, pass).await.unwrap().unwrap().is_ok());
        assert!(matches!(
            row_state(&client, effect).await,
            SendLogState::Recorded { .. }
        ));
    }
    client.shutdown().await;
}

#[tokio::test]
async fn origin_deadline_during_pure_sequence_allocation() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "query").await);
    let (entered, release) = MemoryStore::pause_commit(&client.store.next_sequence_pause);
    let mut pending = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .call_unary(
                    &session,
                    "remote",
                    CallSurface::Management,
                    br#"{"method":"plain","params":{}}"#.to_vec(),
                    SHORT_CALL_MS,
                )
                .await
        }
    });
    timeout(GUARD, entered).await.unwrap().unwrap();
    let result = observe_call_deadline(&mut pending).await;
    release.send(()).unwrap();
    assert!(
        matches!(result, Some(Err(OriginCallError::Deadline))),
        "{result:?}"
    );
}

const SHORT_CALL_MS: u64 = 1_000;

async fn observe_call_deadline<T>(pending: &mut JoinHandle<T>) -> Option<T> {
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(2 * SHORT_CALL_MS)).await;
    tokio::time::resume();
    // Paused time has passed the 1 s call deadline but not live
    // reconciliation's own 10 s wait for an effect_status reply, so only the
    // caller's deadline can end the call here.
    timeout(ABSENCE, pending).await.ok().map(Result::unwrap)
}

fn spawn_short_mutation(
    client: &Arc<Client>,
    session: OriginSession,
) -> JoinHandle<Result<(Terminal, MutationVerdict), OriginCallError>> {
    let client = Arc::clone(client);
    tokio::spawn(async move {
        client
            .call_mutating_with_verdict(
                &session,
                "remote",
                framed_chunk(),
                in_turn(),
                SHORT_CALL_MS,
            )
            .await
    })
}

#[tokio::test]
async fn origin_deadline_during_intent_commit_settles_without_handoff() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let (entered, release) = MemoryStore::pause_commit(&client.store.next_intent_pause);
    let mut pending = spawn_short_mutation(&client, session);
    timeout(GUARD, entered).await.unwrap().unwrap();
    let result = observe_call_deadline(&mut pending).await;
    release.send(()).unwrap();
    assert!(
        matches!(result, Some(Err(OriginCallError::Deadline))),
        "{result:?}"
    );
    timeout(GUARD, async {
        loop {
            let settled = client
                .store
                .state
                .lock()
                .unwrap()
                .rows
                .values()
                .any(|(_, row)| matches!(row.state, SendLogState::NotSent));
            if settled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn origin_deadline_during_recorded_settlement_reports_the_effect() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let (entered, release) = client.store.pause_settlement();
    let mut pending = spawn_short_mutation(&client, session);
    let effect = wire.chunk(true).await;
    wire.write_terminal(
        &effect,
        &Terminal {
            kind: CallFrameKind::Response,
            binary: false,
            body: b"{}".to_vec(),
        },
    )
    .await;
    timeout(GUARD, entered).await.unwrap().unwrap();
    let result = observe_call_deadline(&mut pending).await;
    release.send(()).unwrap();
    assert!(
        matches!(&result, Some(Err(OriginCallError::OutcomeUnknown { effect: actual, .. })) if *actual == effect),
        "{result:?}"
    );
}

#[tokio::test]
async fn origin_deadline_during_live_status_leaves_the_question_open() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let mut pending = spawn_short_mutation(&client, session);
    let effect = wire.chunk(true).await;
    wire.write_terminal(
        &effect,
        &Terminal {
            kind: CallFrameKind::Error,
            binary: false,
            body: br#"{"code":"fed_dispatch_ambiguous","message":"lost local result"}"#.to_vec(),
        },
    )
    .await;
    wire.expect_status(&effect).await;
    let result = observe_call_deadline(&mut pending).await;
    assert!(
        matches!(&result, Some(Err(OriginCallError::OutcomeUnknown { effect: actual, .. })) if *actual == effect),
        "{result:?}"
    );
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Unsettled
    ));

    // The answer still settles the row, and the session goes on.
    wire.status(&effect, EffectStatusKind::Recorded, false)
        .await;
    timeout(GUARD, async {
        while matches!(
            row_state(&client, effect.clone()).await,
            SendLogState::Unsettled
        ) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Recorded { .. }
    ));
    assert!(!wire.origin.is_closed());
}

#[tokio::test]
async fn origin_mutation_advisory_times_out_and_leaves_row_unsettled() {
    assert_uncertain_mutation_retires_transport(true).await;
}

#[tokio::test]
async fn timed_out_mutation_without_a_status_answer_retires_transport_for_recovery() {
    assert_uncertain_mutation_retires_transport(false).await;
}

async fn assert_uncertain_mutation_retires_transport(reply: bool) {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let deadline_ms = if reply { ORIGIN_DEADLINE_MS } else { 500 };
    let mut call = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .call_mutating(&session, "remote", framed_chunk(), in_turn(), deadline_ms)
                .await
        }
    });
    let effect = wire.chunk(true).await;
    if reply {
        wire.write_terminal(
            &effect,
            &Terminal {
                kind: CallFrameKind::Error,
                binary: false,
                body: br#"{"code":"fed_dispatch_ambiguous","message":"outcome unknown"}"#.to_vec(),
            },
        )
        .await;
    }
    // The client first asks for the outcome on the same session: at once after
    // an error that says the outcome is uncertain, or soon after the deadline
    // if nothing came. If the question gets no answer in 10 seconds, the client
    // closes the session, and the next connection's recovery settles the row.
    // The paused clock passes that time without real waiting.
    if reply {
        wire.expect_status(&effect).await;
        tokio::time::pause();
    } else {
        tokio::time::pause();
        wire.expect_status(&effect).await;
    }
    assert!(matches!(wire.next_event().await, SessionEvent::Closed(_)));
    if reply {
        assert!(
            timeout(ABSENCE, &mut call).await.is_err(),
            "advisory returned before the caller's deadline without a recovery answer"
        );
        tokio::time::advance(Duration::from_millis(deadline_ms)).await;
    }
    tokio::time::resume();
    let error = timeout(GUARD, call).await.unwrap().unwrap().unwrap_err();
    assert!(
        matches!(&error, OriginCallError::OutcomeUnknown { effect: actual, .. } if *actual == effect),
        "{error:?}"
    );
    assert_eq!(
        error
            .cause(&cause_test_computer())
            .unwrap()
            .started
            .as_ref()
            .map(fed_core::causes::Started::as_str),
        Some("unknown")
    );
    assert!(
        error
            .to_string()
            .contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
        "{error}"
    );
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Unsettled
    ));

    let mut successor = Wire::connect_origin(&client, true, true).await;
    let install = successor.spawn_install(Arc::clone(&client));
    successor.expect_status(&effect).await;
    successor
        .status(&effect, EffectStatusKind::Recorded, false)
        .await;
    assert!(timeout(GUARD, install).await.unwrap().unwrap().is_ok());
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Recorded { .. }
    ));
    client.shutdown().await;
}

/// Start a mutation that the peer answers with an uncertain `fed_deadline`
/// terminal. The origin keeps the session and asks for the effect's outcome
/// on it; the status query has been seen when this returns, unanswered.
async fn start_mutation_with_advisory(
    client: &Arc<Client>,
) -> (
    Wire,
    OriginSession,
    EffectRef,
    JoinHandle<Result<(Terminal, MutationVerdict), OriginCallError>>,
) {
    let mut first = Wire::connect_origin(client, true, true).await;
    let session = first.install_origin(client).await;
    assert!(first.catalog(1, "mutate").await);
    let pending = tokio::spawn({
        let client = Arc::clone(client);
        let session = session.clone();
        async move {
            client
                .call_mutating_with_verdict(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    let effect = first.chunk(true).await;
    first
        .write_terminal(
            &effect,
            &Terminal {
                kind: CallFrameKind::Error,
                binary: false,
                body: br#"{"code":"fed_deadline","message":"peer deadline elapsed"}"#.to_vec(),
            },
        )
        .await;
    first.expect_status(&effect).await;
    (first, session, effect, pending)
}

#[tokio::test]
async fn origin_mutation_advisory_returns_recorded_result() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (first, session, effect, pending) = start_mutation_with_advisory(&client).await;
    first
        .status(&effect, EffectStatusKind::Recorded, false)
        .await;
    let result = timeout(GUARD, pending).await.unwrap().unwrap().unwrap();
    assert_eq!(
        result,
        (
            Terminal {
                kind: CallFrameKind::Response,
                binary: true,
                body: vec![0xff, 0x00],
            },
            MutationVerdict::Ran,
        )
    );
    assert!(
        !session.handle.is_closed(),
        "an uncertain mutation must not end the session"
    );
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Recorded { .. }
    ));
}

#[tokio::test]
async fn origin_mutation_advisory_returns_proven_not_sent() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (first, session, effect, pending) = start_mutation_with_advisory(&client).await;
    first
        .status(&effect, EffectStatusKind::NotFound, true)
        .await;
    let result = timeout(GUARD, pending).await.unwrap().unwrap();
    assert!(
        matches!(result, Err(OriginCallError::NotSent)),
        "{result:?}"
    );
    assert!(!session.handle.is_closed());
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::NotSent
    ));
}

/// The peer's lane stays closed while the uncertain mutation is asked about:
/// the next mutation's call goes out on the same session only after the
/// status query is answered, and the first call is never resent.
#[tokio::test]
async fn origin_mutation_advisory_releases_lane_for_next_write() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (mut first, session, effect, mut pending) = start_mutation_with_advisory(&client).await;
    let later = tokio::spawn({
        let client = Arc::clone(&client);
        let session = session.clone();
        async move {
            client
                .call_mutating(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    first.no_write().await;
    assert!(
        timeout(ABSENCE, &mut pending).await.is_err(),
        "advisory returned while its status query was still open"
    );
    first
        .status(&effect, EffectStatusKind::Recorded, false)
        .await;
    let next = first.chunk(true).await;
    assert_eq!(
        next.seq,
        effect.seq + 1,
        "the first call must not be resent"
    );
    let terminal = Terminal {
        kind: CallFrameKind::Response,
        binary: true,
        body: vec![0x01],
    };
    first.write_terminal(&next, &terminal).await;
    assert_eq!(
        timeout(GUARD, later).await.unwrap().unwrap().unwrap(),
        terminal
    );
    assert!(timeout(GUARD, pending).await.unwrap().unwrap().is_ok());
    assert!(!session.handle.is_closed());
}

#[tokio::test]
async fn failed_live_settlement_identifies_effect_and_retires_for_recovery() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let call = |session: OriginSession| {
        let client = Arc::clone(&client);
        tokio::spawn(async move {
            client
                .call_mutating(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        })
    };
    let pending = call(session);
    let effect = wire.chunk(true).await;
    store.state.lock().unwrap().recorded_settlement_failures = 1;
    let response = Terminal {
        kind: CallFrameKind::Response,
        binary: true,
        body: vec![0xff],
    };
    wire.write_terminal(&effect, &response).await;
    let result = timeout(GUARD, pending).await.unwrap().unwrap();
    assert!(
        matches!(&result, Err(OriginCallError::OutcomeUnknown { effect: actual, .. }) if *actual == effect),
        "{result:?}"
    );
    assert!(matches!(wire.next_event().await, SessionEvent::Closed(_)));
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Unsettled
    ));

    let mut successor = Wire::connect_origin(&client, true, true).await;
    let install = successor.spawn_install(Arc::clone(&client));
    successor.expect_status(&effect).await;
    successor
        .status(&effect, EffectStatusKind::Recorded, false)
        .await;
    let session = timeout(GUARD, install).await.unwrap().unwrap().unwrap();
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Recorded { .. }
    ));
    *successor.origin_route.lock().unwrap() = Some(session.clone());
    assert!(successor.catalog(2, "mutate").await);
    let pending = call(session);
    let next = successor.chunk(true).await;
    assert_eq!(
        next.seq,
        effect.seq + 1,
        "the recovered mutation must not be sent again"
    );
    successor.write_terminal(&next, &response).await;
    assert_eq!(
        timeout(GUARD, pending).await.unwrap().unwrap().unwrap(),
        response
    );
}

#[tokio::test]
async fn origin_call_recovers_an_opaque_response_without_resending() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let mut first = Wire::connect_origin(&client, true, true).await;
    let session = first.install_origin(&client).await;
    assert!(first.catalog(1, "mutate").await);
    let mut pending = tokio::spawn({
        let client = Arc::clone(&client);
        let session = session.clone();
        async move {
            client
                .call_mutating(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    let effect = first.chunk(true).await;
    first.peer.fence();
    drop(session);

    let mut successor = Wire::connect_origin(&client, true, true).await;
    let installed = successor.spawn_install(Arc::clone(&client));
    successor.expect_status(&effect).await;
    assert!(timeout(ABSENCE, &mut pending).await.is_err());
    successor
        .status(&effect, EffectStatusKind::Recorded, false)
        .await;
    let terminal = timeout(GUARD, pending).await.unwrap().unwrap().unwrap();
    assert_eq!(
        terminal,
        Terminal {
            kind: CallFrameKind::Response,
            binary: true,
            body: vec![0xff, 0x00]
        }
    );
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Recorded { .. }
    ));
    assert!(timeout(GUARD, installed).await.unwrap().unwrap().is_ok());
    // Recovery may publish a keepalive watermark, but it must not retry a call.
    let until = tokio::time::Instant::now() + ABSENCE;
    while let Ok(Some(event)) = tokio::time::timeout_at(until, successor.at_peer.recv()).await {
        assert!(
            matches!(
                event,
                SessionEvent::Frame(FedFrame {
                    header: FedHeader::Keepalive { .. },
                    ..
                })
            ),
            "unexpected recovery event: {event:?}"
        );
    }
}

#[tokio::test]
async fn origin_call_mutating_verdict_recorded_error_recovery() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut first = Wire::connect_origin(&client, true, true).await;
    let session = first.install_origin(&client).await;
    assert!(first.catalog(1, "mutate").await);
    let pending = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .call_mutating_with_verdict(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    let effect = first.chunk(true).await;
    first.peer.fence();

    let mut successor = Wire::connect_origin(&client, true, true).await;
    let installed = successor.spawn_install(Arc::clone(&client));
    successor.expect_status(&effect).await;
    // The authenticated status result establishes a recorded outcome even if
    // the same bytes in a live terminal would prove zero dispatch.
    let terminal = busy();
    let header_json = effect_status_result_header(
        &effect.incarnation,
        effect.seq,
        EPOCH,
        EffectStatusKind::Recorded,
        Some(terminal.kind),
        false,
        true,
    );
    timeout(
        GUARD,
        successor.peer.send(OutboundFrame {
            header_json,
            body: terminal.body.clone(),
        }),
    )
    .await
    .unwrap()
    .unwrap();
    let (returned, verdict) = timeout(GUARD, pending).await.unwrap().unwrap().unwrap();
    assert_eq!(returned, terminal);
    assert_eq!(verdict, MutationVerdict::Ran);
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Recorded { kind, body, binary: false }
            if kind.as_deref() == Some("error") && body.as_deref() == Some(terminal.body.as_slice())
    ));
    assert!(timeout(GUARD, installed).await.unwrap().unwrap().is_ok());
}

#[tokio::test]
async fn origin_call_framed_checks_current_features_and_both_size_limits() {
    let client = Client::new(MemoryStore::new());
    let mut first = Wire::connect_origin(&client, true, true).await;
    let session = first.install_origin(&client).await;
    assert!(first.catalog(1, "query").await);
    for (head, payload, expected) in [
        (CHUNK_HEAD, vec![0; 4], "payload-size"),
        (CHUNK_HEAD, vec![0; 1024 * 1024], "body-size"),
        (
            br#"{"method":"plain","params":{}}"#.as_slice(),
            vec![],
            "not-declared",
        ),
        (
            br#"{"method":"upload.chunk","method":"upload.chunk","params":{}}"#.as_slice(),
            vec![],
            "bad-head",
        ),
    ] {
        let result = client
            .call_framed(
                &session,
                "remote",
                head.to_vec(),
                payload,
                ORIGIN_DEADLINE_MS,
            )
            .await;
        assert!(
            matches!(
                (expected, &result),
                ("payload-size", Err(OriginCallError::PayloadTooLarge))
                    | ("body-size", Err(OriginCallError::BodyTooLarge))
                    | ("not-declared", Err(OriginCallError::PayloadUnsupported))
                    | ("bad-head", Err(OriginCallError::InvalidHead))
            ),
            "{expected}: {result:?}"
        );
    }
    first.no_write().await;
    session.close();
    let mut second = Wire::connect_origin(&client, true, false).await;
    let successor = second.install_origin(&client).await;
    assert!(second.catalog(2, "query").await);
    assert!(matches!(
        client
            .call_framed(
                &successor,
                "remote",
                CHUNK_HEAD.to_vec(),
                PAYLOAD.to_vec(),
                ORIGIN_DEADLINE_MS
            )
            .await,
        Err(OriginCallError::FramingUnsupported)
    ));
    second.no_write().await;
}

#[tokio::test]
async fn origin_call_mutating_verdict_fed_busy() {
    assert_live_mutation_verdict(busy(), MutationVerdict::DidNotRun).await;
}

#[tokio::test]
async fn origin_call_mutating_verdict_unlisted_fed_error() {
    let terminal = Terminal {
        body: br#"{"code":"fed_future_error","message":"outcome unspecified"}"#.to_vec(),
        ..busy()
    };
    assert_live_mutation_verdict(terminal, MutationVerdict::Unknown).await;
}

#[tokio::test]
async fn origin_call_mutating_verdict_executor_error() {
    let terminal = Terminal {
        body: br#"{"code":"executor_error","message":"operation refused"}"#.to_vec(),
        ..busy()
    };
    assert_live_mutation_verdict(terminal, MutationVerdict::Ran).await;
}

#[tokio::test]
async fn origin_call_binary_error_cannot_prove_zero_dispatch() {
    // A binary reply's bytes can resemble a federation error, but they don't
    // prove the mutation was never dispatched, so it must settle ambiguous.
    let terminal = Terminal {
        binary: true,
        ..busy()
    };
    assert_live_mutation_verdict(terminal, MutationVerdict::Unknown).await;
}

async fn assert_live_mutation_verdict(terminal: Terminal, expected_verdict: MutationVerdict) {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    assert!(wire.catalog(1, "mutate").await);
    let pending = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .call_mutating_with_verdict(
                    &session,
                    "remote",
                    framed_chunk(),
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    let effect = wire.chunk(true).await;
    wire.write_terminal(&effect, &terminal).await;
    let (returned, verdict) = timeout(GUARD, pending).await.unwrap().unwrap().unwrap();
    assert_eq!(returned, terminal);
    assert_eq!(verdict, expected_verdict);
    let state = row_state(&client, effect).await;
    assert!(
        matches!(
            (verdict, &state),
            (MutationVerdict::Ran, SendLogState::Recorded { .. })
                | (MutationVerdict::DidNotRun, SendLogState::NotSent)
                | (MutationVerdict::Unknown, SendLogState::Ambiguous)
        ),
        "{verdict:?} does not match {state:?}"
    );
}

async fn leaf_transport() -> ((DuplexStream, NoiseSession), (DuplexStream, NoiseSession)) {
    leaf_transport_with_keys(
        Arc::new(DeviceKeypair::generate().unwrap()),
        Arc::new(DeviceKeypair::generate().unwrap()),
    )
    .await
}

async fn leaf_transport_with_keys(
    leaf_key: Arc<DeviceKeypair>,
    server_key: Arc<DeviceKeypair>,
) -> ((DuplexStream, NoiseSession), (DuplexStream, NoiseSession)) {
    leaf_transport_with_room(leaf_key, server_key, 1 << 20).await
}

/// `room` is how many bytes a side can write before the other one reads.
async fn leaf_transport_with_room(
    leaf_key: Arc<DeviceKeypair>,
    server_key: Arc<DeviceKeypair>,
    room: usize,
) -> ((DuplexStream, NoiseSession), (DuplexStream, NoiseSession)) {
    let (mut local, mut remote) = tokio::io::duplex(room);
    let pins = [leaf_key.public()];
    let (leaf_noise, server_noise) = timeout(GUARD, async {
        tokio::join!(
            initiate(&mut local, leaf_key, server_key.public()),
            respond(&mut remote, server_key, &pins),
        )
    })
    .await
    .unwrap();
    (
        (local, leaf_noise.unwrap()),
        (remote, server_noise.unwrap()),
    )
}

fn leaf_hello() -> crate::leaf_session::LeafHello {
    crate::leaf_session::LeafHello {
        device_name: "leaf".into(),
        max_body_bytes: fed_core::profile::DEFAULT_MAX_BODY_BYTES,
        app_version: None,
        departure: None,
    }
}

fn serving_hello() -> HelloParams {
    let mut hello = hello("server", PEER_INCARNATION, EPOCH, true);
    hello
        .features
        .extend([FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1].map(str::to_owned));
    hello.max_subscriptions = 1;
    hello
}

struct LeafPeer {
    handle: SessionHandle,
    events: mpsc::Receiver<SessionEvent>,
    driver: JoinHandle<()>,
    hello: NegotiatedSession,
}

impl LeafPeer {
    async fn connect(
        client: &Arc<Client>,
    ) -> (JoinHandle<Result<OriginSession, LeafSessionError>>, Self) {
        let (local, remote) = leaf_transport().await;
        Self::connect_transport(client, local, remote, serving_hello()).await
    }

    async fn connect_transport<T>(
        client: &Arc<Client>,
        local: (T, NoiseSession),
        remote: (DuplexStream, NoiseSession),
        params: HelloParams,
    ) -> (JoinHandle<Result<OriginSession, LeafSessionError>>, Self)
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_transport_with_rekey(client, local, remote, params, None).await
    }

    async fn connect_transport_with_rekey<T>(
        client: &Arc<Client>,
        local: (T, NoiseSession),
        remote: (DuplexStream, NoiseSession),
        params: HelloParams,
        rekey: Option<oneshot::Sender<fed_core::session::RekeyTrigger>>,
    ) -> (JoinHandle<Result<OriginSession, LeafSessionError>>, Self)
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (local, leaf_noise) = local;
        let (mut remote, mut server_noise) = remote;
        let client = Arc::clone(client);
        let peer = leaf_noise.peer_static();
        client
            .store_call(move |store| store.pin_peer(peer))
            .await
            .unwrap();
        let opened = tokio::spawn(async move {
            if let Some(rekey) = rekey {
                client
                    .open_leaf(local, leaf_noise, leaf_hello(), None, None, |driver| {
                        let _ = rekey.send(driver.rekey_trigger());
                    })
                    .await
                    .map(|(session, _)| session)
            } else {
                client
                    .open_leaf_session(local, leaf_noise, "leaf".into())
                    .await
            }
        });
        let hello = exchange_hello(&mut remote, &mut server_noise, &params)
            .await
            .unwrap();
        let (driver, handle, events) =
            SessionDriver::new(remote, server_noise, hello.clone(), params);
        let driver = tokio::spawn(driver.run());
        (
            opened,
            Self {
                handle,
                events,
                driver,
                hello,
            },
        )
    }

    async fn empty_catalog(&mut self) -> u64 {
        let event = timeout(GUARD, self.events.recv()).await.unwrap().unwrap();
        let SessionEvent::CatalogFrame {
            frame:
                FedFrame {
                    header: FedHeader::Catalog { generation },
                    body,
                },
            ..
        } = event
        else {
            panic!("expected the leaf's first frame to be a catalog, got {event:?}");
        };
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"modules": []})
        );
        generation
    }

    async fn next_frame(&mut self) -> FedFrame {
        match timeout(GUARD, self.events.recv()).await.unwrap().unwrap() {
            SessionEvent::Frame(frame) => frame,
            event => panic!("expected an ordinary frame, got {event:?}"),
        }
    }

    async fn send(&self, header: serde_json::Value, body: &[u8]) {
        timeout(
            GUARD,
            self.handle.send(OutboundFrame {
                header_json: serde_json::to_vec(&header).unwrap(),
                body: body.to_vec(),
            }),
        )
        .await
        .unwrap()
        .unwrap();
    }
}

#[tokio::test]
async fn leaf_applied_catalog_projects_translated_entries_and_notifies_until_close() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (local, remote) = leaf_transport().await;
    let mut hello = serving_hello();
    hello.features.push(FEATURE_FRAMED_CALLS_V1.to_owned());
    let (opened, mut peer) = LeafPeer::connect_transport(&client, local, remote, hello).await;
    peer.empty_catalog().await;
    let session = timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
    assert_eq!(session.applied_catalog(), None);
    let mut first = Box::pin(session.wait_for_catalog_change(None));
    assert!(first.as_mut().now_or_never().is_none());

    peer.send(
        serde_json::json!({"type": "catalog", "generation": 1}),
        br#"{"modules":[{
            "module_id":"remote", "module_version":"1", "concurrency":"serial",
            "provides":["person-wrote/v1", "bad word"],
            "tools":[{"name":"invoke", "execution_mode":"unfenceable"}],
            "management":{"operations":[
                {"name":"watch", "kind":"query", "delivery":"watch", "payload":{"max_bytes":10}},
                {"name":"upload.chunk", "kind":"mutate", "payload":{"max_bytes":3}},
                {"name":"unsupported", "kind":"query", "delivery":"unknown"}
            ]}
        }]}"#,
    )
    .await;
    let initial = timeout(GUARD, first).await.unwrap().unwrap();
    assert_eq!(
        initial,
        AppliedCatalog {
            generation: 1,
            modules: vec![AppliedModule {
                module_id: "remote".into(),
                provides: vec!["person-wrote/v1".into()],
                tools: vec![AppliedTool {
                    name: "invoke".into(),
                    execution_mode: ToolExecutionMode::Unfenceable,
                    payload_max_bytes: None,
                }],
                operations: vec![
                    AppliedOperation {
                        name: "upload.chunk".into(),
                        kind: OperationKind::Mutate,
                        delivery: OperationDelivery::Unary,
                        payload_max_bytes: Some(3),
                    },
                    AppliedOperation {
                        name: "watch".into(),
                        kind: OperationKind::Query,
                        delivery: OperationDelivery::Watch,
                        payload_max_bytes: None,
                    },
                ],
            }],
        }
    );
    assert_eq!(session.applied_catalog().as_ref(), Some(&initial));

    let mut next = Box::pin(session.wait_for_catalog_change(Some(initial.generation)));
    assert!(next.as_mut().now_or_never().is_none());
    assert!(!session.apply_catalog(1, br#"{"modules":[]}"#).unwrap());
    assert!(matches!(
        session.apply_catalog(2, b"{}"),
        Err(OriginCallError::InvalidCatalog(_))
    ));
    assert!(next.as_mut().now_or_never().is_none());
    assert_eq!(session.applied_catalog().as_ref(), Some(&initial));

    peer.send(
        serde_json::json!({"type": "catalog", "generation": 2}),
        br#"{"modules":[]}"#,
    )
    .await;
    let updated = timeout(GUARD, next).await.unwrap().unwrap();
    assert_eq!(updated.generation, 2);
    assert!(updated.modules.is_empty());
    assert_eq!(session.applied_catalog().as_ref(), Some(&updated));
    assert_eq!(
        session
            .wait_for_catalog_change(Some(initial.generation))
            .now_or_never()
            .expect("already applied update should be ready")
            .unwrap(),
        updated
    );

    let mut closing = Box::pin(session.wait_for_catalog_change(Some(updated.generation)));
    assert!(closing.as_mut().now_or_never().is_none());
    peer.handle.fence();
    assert!(matches!(
        timeout(GUARD, closing).await.unwrap(),
        Err(OriginCallError::SessionClosed)
    ));
    assert_eq!(session.applied_catalog().as_ref(), Some(&updated));
}

#[tokio::test]
async fn leaf_catalog_history_retains_only_current_and_live_incarnations() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    // An installation ends the session before it. Its owner can notice that
    // later, and until then the session counts.
    let first = Wire::connect_origin(&client, true, true).await;
    let first = first.install(&client).await;
    let overlap = Wire::connect_origin(&client, true, true).await;
    let overlap = overlap.install(&client).await;
    let empty = br#"{"modules":[]}"#;
    assert!(first.apply_catalog(10, empty).unwrap());
    assert!(!overlap.apply_catalog(10, empty).unwrap());
    first.close();

    let successor = Wire::connect_origin(&client, true, true).await;
    let mut hello = successor.negotiated.clone();
    hello.peer_incarnation = ORIGIN_INCARNATION.into();
    let session = client
        .install_session(
            PEER.into(),
            &hello,
            successor.origin.clone(),
            Arc::clone(&successor.pending),
        )
        .await
        .unwrap();
    assert!(session.apply_catalog(1, empty).unwrap());
    assert_eq!(client.catalog_history_incarnations(PEER), 2);
    overlap.close();
    assert_eq!(
        client.catalog_history_incarnations(PEER),
        1,
        "closed handles must not keep an obsolete incarnation in the registry"
    );
    session.close();
    assert_eq!(
        client.catalog_history_incarnations(PEER),
        1,
        "retain the current watermark across a partition"
    );
    let redial = Wire::connect_origin(&client, true, true).await;
    let redial = client
        .install_session(
            PEER.into(),
            &hello,
            redial.origin.clone(),
            Arc::clone(&redial.pending),
        )
        .await
        .unwrap();
    assert!(!redial.apply_catalog(1, empty).unwrap());
}

#[tokio::test]
async fn leaf_catalog_history_clears_a_tombstone_observed_during_admission() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, _peer, _, _) = gated_leaf_session(&client).await;
    let key = session.leaf_peer.unwrap();
    let peer = key.fingerprint();
    assert_eq!(client.catalog_history_incarnations(&peer), 1);
    client.store.state.lock().unwrap().remove_for_good(key);
    assert!(!client.leaf_peer_admitted(key).await);
    assert_eq!(client.catalog_history_incarnations(&peer), 0);
}

#[tokio::test]
async fn leaf_catalog_history_clears_an_unpinned_peer_on_retirement() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, peer, _, _) = gated_leaf_session(&client).await;
    let key = session.leaf_peer.unwrap();
    let fingerprint = key.fingerprint();
    assert_eq!(client.catalog_history_incarnations(&fingerprint), 1);
    client.store.state.lock().unwrap().pins.remove(&key);
    peer.handle.fence();
    timeout(GUARD, async {
        while client.catalog_history_incarnations(&fingerprint) != 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn leaf_catalog_waits_for_shared_body_credit() {
    let max = fed_core::frame::MAX_CATALOG_BODY_BYTES as usize;
    let mut client = Client::new(MemoryStore::new());
    client.catalog_credits = fed_core::session::CatalogCreditPool::new(max);
    let client = Arc::new(client);

    let ((mut first, mut first_noise), (mut source, mut source_noise)) = leaf_transport().await;
    let first_hello = serving_hello();
    let source_hello = serving_hello();
    let (first_session, source_session) = tokio::join!(
        exchange_hello(&mut first, &mut first_noise, &first_hello),
        exchange_hello(&mut source, &mut source_noise, &source_hello),
    );
    let (first, _first_handle, mut first_events) = SessionDriver::new_with_catalog_credit_pool(
        first,
        first_noise,
        first_session.unwrap(),
        first_hello,
        client.catalog_credits.clone(),
    );
    let (source, sender, _source_events) =
        SessionDriver::new(source, source_noise, source_session.unwrap(), source_hello);
    tokio::spawn(first.run());
    tokio::spawn(source.run());
    let mut body = br#"{"modules":[]}"#.to_vec();
    body.resize(max, b' ');
    sender
        .send(OutboundFrame {
            header_json: catalog_header(1),
            body,
        })
        .await
        .unwrap();
    let held = timeout(GUARD, first_events.recv()).await.unwrap();
    assert!(matches!(held, Some(SessionEvent::CatalogFrame { .. })));

    let (session, peer, _, _) = gated_leaf_session(&client).await;
    peer.send(
        serde_json::json!({"type":"catalog","generation":1}),
        br#"{"modules":[]}"#,
    )
    .await;
    let mut catalog = Box::pin(session.wait_for_catalog_change(None));
    assert!(
        timeout(ABSENCE, &mut catalog).await.is_err(),
        "one full catalog already owns the shared pool"
    );
    drop(held);
    assert_eq!(
        timeout(GUARD, catalog).await.unwrap().unwrap().generation,
        1
    );
}

#[tokio::test]
async fn leaf_catalog_projection_is_built_once_at_publication() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let mut wire = Wire::connect_origin(&client, true, true).await;
    let session = wire.install_origin(&client).await;
    crate::origin::CATALOG_PROJECTION_BUILDS.with(|builds| builds.set(0));
    assert!(wire.catalog(1, "query").await);
    let builds = || crate::origin::CATALOG_PROJECTION_BUILDS.with(std::cell::Cell::get);
    assert_eq!(builds(), 1, "publication must build the ordered view");
    let first = session.applied_catalog().unwrap();
    assert_eq!(session.wait_for_catalog_change(None).await.unwrap(), first);
    assert_eq!(session.applied_catalog().unwrap(), first);
    assert_eq!(builds(), 1, "reads must reuse the ordered view");
    assert!(!wire.catalog(1, "mutate").await);
    assert_eq!(builds(), 1, "a stale catalog cannot create a projection");
}

#[tokio::test]
async fn leaf_catalog_checks_class_a_before_freshness_and_sends_bye() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut peer, _, _) = gated_leaf_session(&client).await;
    assert!(session.apply_catalog(10, br#"{"modules":[]}"#).unwrap());
    let modules = (0..65)
        .map(|n| {
            serde_json::json!({"module_id": format!("module-{n}"),
            "management":{"operations":[{"name":"get", "kind":"query"}]}})
        })
        .collect::<Vec<_>>();
    let body = serde_json::to_vec(&serde_json::json!({"modules": modules})).unwrap();
    for generation in [9, 11] {
        assert!(matches!(
            session.apply_catalog(generation, &body),
            Err(OriginCallError::InvalidCatalog(_))
        ));
        assert_eq!(session.applied_catalog().unwrap().generation, 10);
    }
    peer.send(serde_json::json!({"type":"catalog", "generation":9}), &body)
        .await;
    let reason = peer_close_reason(&mut peer).await;
    assert!(
        matches!(&reason, Some(CloseReason::PeerBye { code }) if code == "fed_protocol_violation"),
        "{reason:?}"
    );
    assert_eq!(session.applied_catalog().unwrap().generation, 10);
}

#[tokio::test]
async fn leaf_rekey_drains_an_admitted_pure_call_before_rotation_bye() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (local, remote) = leaf_transport().await;
    let (trigger, rekey) = oneshot::channel();
    let (opened, mut peer) = LeafPeer::connect_transport_with_rekey(
        &client,
        local,
        remote,
        serving_hello(),
        Some(trigger),
    )
    .await;
    peer.empty_catalog().await;
    let session = timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
    session
        .apply_catalog(
            1,
            br#"{"modules":[{"module_id":"remote","management":{"operations":[{"name":"upload.chunk","kind":"query"}]}}]}"#,
        )
        .unwrap();
    let pending = tokio::spawn({
        let client = Arc::clone(&client);
        async move { unary_chunk(&client, &session).await }
    });
    let FedHeader::Call { effect, .. } = peer.next_frame().await.header else {
        panic!("expected the call to be admitted before rekey");
    };
    assert!(rekey.await.unwrap().request());
    timeout(
        GUARD,
        peer.handle.send(OutboundFrame {
            header_json: call_frame_header(
                &effect.incarnation,
                effect.seq,
                "response",
                false,
                true,
                false,
            ),
            body: b"{}".to_vec(),
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        timeout(GUARD, pending)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .body,
        b"{}"
    );
    let closed = timeout(GUARD, peer.events.recv()).await.unwrap();
    assert!(
        matches!(closed, Some(SessionEvent::Closed(CloseReason::PeerBye { code })) if code == "fed_rekey")
    );
}

#[tokio::test]
async fn leaf_rekey_routes_watch_end_read_before_its_bye() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (trigger, rekey) = oneshot::channel();
    let (session, mut peer, reads, writes) =
        gated_leaf_session_with_rekey(&client, Some(trigger)).await;
    let mut watch = session
        .open_watch("remote", "get.watch", b"{}".to_vec())
        .await
        .unwrap();
    let FedHeader::Subscribe { id, .. } = peer.next_frame().await.header else {
        panic!("expected a subscribe");
    };
    peer.send(serde_json::json!({"type":"open","id":id}), &[])
        .await;
    peer.send(serde_json::json!({"type":"notice","id":id}), b"first")
        .await;
    assert_eq!(
        timeout(GUARD, watch.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        b"first"
    );
    writes.close();
    session
        .handle
        .send(OutboundFrame {
            header_json: br#"{"type":"keepalive"}"#.to_vec(),
            body: Vec::new(),
        })
        .await
        .unwrap();
    timeout(GUARD, async {
        while writes.0.waker.lock().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert!(rekey.await.unwrap().request());
    timeout(GUARD, async {
        while session.accepting_calls() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    // The blocked write keeps the driver's queued bye from stopping reads.
    let end = serde_json::json!({"type":"end","id":id,"reason":"completed"});
    let wire_len = serde_json::to_vec(&end).unwrap().len() + 8 + 16 + 4;
    let before = reads
        .0
        .received_bytes
        .load(std::sync::atomic::Ordering::Relaxed);
    peer.send(end, &[]).await;
    timeout(GUARD, async {
        while reads
            .0
            .received_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
            < before + wire_len
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    writes.open();
    let result = timeout(GUARD, watch.next()).await.unwrap();
    assert!(result.is_none(), "the received clean end became {result:?}");
    assert!(
        matches!(peer_close_reason(&mut peer).await, Some(CloseReason::PeerBye { code }) if code == "fed_rekey")
    );
}

/// The computer ends the pairing while this device replaces an old session:
/// first with a call still running, then with this device's own goodbye queued.
#[tokio::test]
async fn leaf_rekey_notices_that_the_computer_ended_the_pairing() {
    for call_running in [true, false] {
        let client = Arc::new(Client::new(MemoryStore::new()));
        let ((local, leaf_noise), (mut remote, mut server_noise)) = leaf_transport().await;
        let computer = leaf_noise.peer_static();
        client
            .store_call(move |store| store.pin_peer(computer))
            .await
            .unwrap();
        let writes = Gate::default();
        let local = GatedStream {
            inner: local,
            reads: Gate::default(),
            writes: writes.clone(),
        };
        let (trigger, rekey) = oneshot::channel();
        let opened = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .open_leaf(local, leaf_noise, leaf_hello(), None, None, |driver| {
                        let _ = trigger.send(driver.rekey_trigger());
                    })
                    .await
            }
        });
        let hello = exchange_hello(&mut remote, &mut server_noise, &serving_hello())
            .await
            .unwrap();
        let (driver, handle, events) =
            SessionDriver::new(remote, server_noise, hello.clone(), serving_hello());
        let mut peer = LeafPeer {
            handle,
            events,
            driver: tokio::spawn(driver.run()),
            hello,
        };
        peer.empty_catalog().await;
        let (session, routed) = timeout(GUARD, opened).await.unwrap().unwrap().unwrap();

        if call_running {
            session
                .apply_catalog(
                    1,
                    br#"{"modules":[{"module_id":"remote","management":{"operations":[{"name":"upload.chunk","kind":"query"}]}}]}"#,
                )
                .unwrap();
            let (client, session) = (Arc::clone(&client), session.clone());
            tokio::spawn(async move { unary_chunk(&client, &session).await });
            assert!(matches!(
                peer.next_frame().await.header,
                FedHeader::Call { .. }
            ));
        } else {
            // The driver takes no goodbye while it writes a frame.
            writes.close();
            session
                .handle
                .send(OutboundFrame {
                    header_json: br#"{"type":"keepalive"}"#.to_vec(),
                    body: Vec::new(),
                })
                .await
                .unwrap();
            timeout(GUARD, async {
                while writes.0.waker.lock().unwrap().is_none() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
        }
        assert!(rekey.await.unwrap().request());
        timeout(GUARD, async {
            while session.accepting_calls() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        peer.handle.bye("fed_tombstoned").await.unwrap();
        let exit = timeout(GUARD, routed).await.unwrap().unwrap();
        assert!(
            exit == crate::leaf_session::LeafExit::RemovedByComputer,
            "call running: {call_running}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn leaf_session_routes_startup_catalog_recovery_and_live_confirmations() {
    assert_leaf_startup_recovery(false).await;
    assert_leaf_startup_recovery(true).await;
}

async fn assert_leaf_startup_recovery(v2: bool) {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (local, remote) = leaf_transport().await;
    let peer = PeerEpoch {
        fingerprint: local.1.peer_static().fingerprint(),
        incarnation: PEER_INCARNATION.into(),
        ledger_epoch: EPOCH.into(),
    };
    let unsettled = client
        .store_call(move |store| {
            let effect = EffectRef {
                incarnation: ORIGIN_INCARNATION.into(),
                seq: store.next_sequence()?,
            };
            store.record_intent(&peer, &effect, "remote", "write")?;
            Ok(effect)
        })
        .await
        .unwrap();
    let mut params = serving_hello();
    if v2 {
        params.features.push(FEATURE_EFFECTS_V2.to_owned());
    }
    let (mut opened, mut peer) = LeafPeer::connect_transport(&client, local, remote, params).await;
    assert!(peer.hello.peer_supports_effects());
    assert_eq!(peer.hello.peer_supports_effects_v2(), v2);
    peer.empty_catalog().await;
    assert_eq!(
        peer.next_frame().await.header,
        FedHeader::EffectStatus {
            effect: unsettled.clone()
        }
    );

    peer.send(
        serde_json::json!({"type":"catalog","generation":1}),
        br#"{
        "modules":[{"module_id":"remote","module_version":"1",
        "management":{"operations":[{"name":"write","kind":"mutate"}]}}]
    }"#,
    )
    .await;
    assert!(timeout(ABSENCE, &mut opened).await.is_err());
    let (status, kind, body) = if v2 {
        (EffectStatusKind::Confirmed, None, Vec::new())
    } else {
        (
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            b"{}".to_vec(),
        )
    };
    timeout(
        GUARD,
        peer.handle.send(OutboundFrame {
            header_json: effect_status_result_header(
                &unsettled.incarnation,
                unsettled.seq,
                EPOCH,
                status,
                kind,
                false,
                true,
            ),
            body,
        }),
    )
    .await
    .unwrap()
    .unwrap();

    let session = timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
    let recovered = row_state(&client, unsettled.clone()).await;
    if v2 {
        assert!(
            matches!(recovered, SendLogState::Ambiguous),
            "{recovered:?}"
        );
    } else {
        let SendLogState::Recorded { kind, body, binary } = recovered else {
            panic!("expected a recovered response, got {recovered:?}");
        };
        assert_eq!(kind.as_deref(), Some("response"));
        assert_eq!(body.as_deref(), Some(b"{}".as_slice()));
        // Status does not say whether the response was binary; retain opaque bytes.
        assert!(binary);
    }
    assert_eq!(
        client.keepalive_confirmations(&session).await.unwrap(),
        (Some(unsettled.clone()), None)
    );
    // The session starts by confirming what recovery has just settled.
    let started = timeout(GUARD, peer.events.recv()).await.unwrap().unwrap();
    assert!(
        matches!(&started, SessionEvent::Keepalive {
            confirmed_watermark: Some(settled),
            confirmed_effects: None,
        } if *settled == unsettled),
        "{started:?}"
    );
    let call = tokio::spawn({
        let client = Arc::clone(&client);
        let session = session.clone();
        async move {
            client
                .call_mutating(
                    &session,
                    "remote",
                    OriginRequest::Unary {
                        surface: CallSurface::Management,
                        body: br#"{"method":"write","params":{}}"#.to_vec(),
                    },
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    let FedHeader::Call {
        effect,
        mutating: Some(true),
        ..
    } = peer.next_frame().await.header
    else {
        panic!("expected a mutation classified by the catalog received during recovery");
    };
    let terminal = Terminal {
        kind: CallFrameKind::Response,
        binary: true,
        body: vec![0xff, 0x00],
    };
    timeout(
        GUARD,
        peer.handle.send(OutboundFrame {
            header_json: call_frame_header(
                &effect.incarnation,
                effect.seq,
                "response",
                true,
                true,
                false,
            ),
            body: terminal.body.clone(),
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        timeout(GUARD, call).await.unwrap().unwrap().unwrap(),
        terminal
    );
    assert_eq!(
        client.keepalive_confirmations(&session).await.unwrap(),
        (Some(effect.clone()), None)
    );

    timeout(GUARD, async {
        loop {
            match peer.events.recv().await.unwrap() {
                SessionEvent::Keepalive {
                    confirmed_watermark: Some(watermark),
                    confirmed_effects,
                } => {
                    assert!(confirmed_effects.is_none());
                    if watermark == effect {
                        break;
                    }
                }
                event => panic!("expected origin confirmations on a keepalive, got {event:?}"),
            }
        }
    })
    .await
    .unwrap();
    timeout(GUARD, client.shutdown()).await.unwrap();
}

impl Drop for LeafPeer {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[tokio::test]
async fn clean_leaf_reconnect_seeds_durable_watermark_without_new_calls() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let leaf_key = Arc::new(DeviceKeypair::generate().unwrap());
    let server_key = Arc::new(DeviceKeypair::generate().unwrap());
    let (local, remote) =
        leaf_transport_with_keys(Arc::clone(&leaf_key), Arc::clone(&server_key)).await;
    let (opened, mut first) =
        LeafPeer::connect_transport(&client, local, remote, serving_hello()).await;
    first.empty_catalog().await;
    let session = timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
    let mutation = client
        .begin_mutation(&session, "remote".into(), "write".into())
        .await
        .unwrap();
    let effect = mutation.effect().clone();
    mutation.settle_never_written().await.unwrap();
    session.close();
    drop(first);

    let (local, remote) = leaf_transport_with_keys(leaf_key, server_key).await;
    let (opened, mut successor) =
        LeafPeer::connect_transport(&client, local, remote, serving_hello()).await;
    successor.empty_catalog().await;
    timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
    let event = timeout(GUARD, successor.events.recv())
        .await
        .unwrap()
        .unwrap();
    let SessionEvent::Keepalive {
        confirmed_watermark,
        confirmed_effects,
    } = event
    else {
        panic!("expected an idle reconnect keepalive, got {event:?}");
    };
    assert_eq!(confirmed_watermark, Some(effect));
    assert!(confirmed_effects.is_none());
    client.shutdown().await;
}

#[tokio::test]
async fn leaf_session_hello_and_empty_catalog_persist_across_reopen() {
    let store = MemoryStore::new();
    let mut previous = 0;
    for _ in 0..2 {
        let client = Arc::new(Client::new(Arc::clone(&store)));
        let (opened, mut peer) = LeafPeer::connect(&client).await;
        assert!(peer.hello.peer_supports_subscriptions());
        assert_eq!(peer.hello.peer_max_subscriptions, None);
        assert_eq!(peer.hello.peer_incarnation, ORIGIN_INCARNATION);
        assert_eq!(peer.hello.peer_ledger_epoch, "local-ledger-epoch");
        let generation = peer.empty_catalog().await;
        assert!(generation > previous);
        previous = generation;
        timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
        timeout(GUARD, client.shutdown()).await.unwrap();
    }
}

#[tokio::test]
async fn leaf_session_hello_refuses_missing_serving_cap_on_the_wire() {
    let client = Client::new(MemoryStore::new());
    let ((local, leaf_noise), (mut remote, mut server_noise)) = leaf_transport().await;
    let peer = leaf_noise.peer_static();
    client
        .store_call(move |store| store.pin_peer(peer))
        .await
        .unwrap();
    let script = async {
        let mut header: serde_json::Value =
            serde_json::from_slice(&encode_hello(&serving_hello(), &Default::default())).unwrap();
        header.as_object_mut().unwrap().remove("max_subscriptions");
        let hello = encode_frame(&serde_json::to_vec(&header).unwrap(), &[]).unwrap();
        server_noise.send_all(&mut remote, &hello).await.unwrap();
        let mut assembler = FrameAssembler::new(1024 * 1024);
        let mut headers = Vec::new();
        while headers.len() < 2 {
            let mut plaintext = Vec::new();
            assert_ne!(
                server_noise
                    .recv_chunk(&mut remote, &mut plaintext)
                    .await
                    .unwrap(),
                0
            );
            headers.extend(
                assembler
                    .feed(&plaintext)
                    .unwrap()
                    .into_iter()
                    .map(|frame| frame.header),
            );
        }
        assert!(
            matches!(&headers[..], [FedHeader::Hello(_), FedHeader::Bye { code, .. }] if code == "fed_limits_unsupported")
        );
    };
    let (opened, ()) = timeout(GUARD, async {
        tokio::join!(
            client.open_leaf_session(local, leaf_noise, "leaf".into()),
            script
        )
    })
    .await
    .unwrap();
    assert!(
        matches!(opened, Err(LeafSessionError::Hello(error)) if error.bye_code() == Some("fed_limits_unsupported"))
    );
}

#[tokio::test]
async fn leaf_session_watch_drop_keeps_cap_one_slot_until_end() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (opened, mut peer) = LeafPeer::connect(&client).await;
    peer.empty_catalog().await;
    let session = timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
    let mut watch = session
        .open_watch("remote", "get.watch", b"{}".to_vec())
        .await
        .unwrap();
    assert!(matches!(
        peer.next_frame().await.header,
        FedHeader::Subscribe { id: 1, .. }
    ));
    peer.send(serde_json::json!({"type":"open", "id":1}), &[])
        .await;
    peer.send(serde_json::json!({"type":"notice", "id":1}), br#"{"n":42}"#)
        .await;
    assert_eq!(
        timeout(GUARD, watch.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        br#"{"n":42}"#
    );
    drop(watch);
    assert!(matches!(
        peer.next_frame().await.header,
        FedHeader::Unsubscribe { id: 1 }
    ));
    assert!(matches!(
        session
            .open_watch("remote", "get.watch", b"{}".to_vec())
            .await,
        Err(WatchError::Limit)
    ));
    assert!(
        timeout(ABSENCE, peer.events.recv()).await.is_err(),
        "a denied watch must send nothing"
    );

    peer.send(
        serde_json::json!({"type":"end", "id":1, "reason":"unsubscribed"}),
        &[],
    )
    .await;
    let mut next = timeout(GUARD, async {
        loop {
            match session
                .open_watch("remote", "get.watch", b"{}".to_vec())
                .await
            {
                Ok(watch) => break watch,
                Err(WatchError::Limit) => tokio::task::yield_now().await,
                Err(error) => panic!("watch slot did not reopen: {error}"),
            }
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        peer.next_frame().await.header,
        FedHeader::Subscribe { id: 2, .. }
    ));
    drop(peer);
    assert!(matches!(
        timeout(GUARD, next.next()).await.unwrap(),
        Some(Err(WatchError::SessionClosed))
    ));
    assert!(next.next().await.is_none());
    timeout(GUARD, client.shutdown()).await.unwrap();
}

/// Shutdown ends a running session with `fed_shutdown`, written after the
/// frames already queued on it, instead of dropping the session's transport.
#[tokio::test]
async fn shutdown_writes_queued_frames_then_says_goodbye() {
    let store = MemoryStore::new();
    let client = Client::new(Arc::clone(&store));
    let (mut origin_stream, mut peer_stream) = tokio::io::duplex(1024 * 1024);
    let origin_key = Arc::new(DeviceKeypair::generate().unwrap());
    let peer_key = Arc::new(DeviceKeypair::generate().unwrap());
    let pins = [origin_key.public()];
    let (origin_noise, peer_noise) = tokio::join!(
        initiate(&mut origin_stream, origin_key, peer_key.public()),
        respond(&mut peer_stream, peer_key, &pins),
    );
    let (mut origin_noise, mut peer_noise) = (origin_noise.unwrap(), peer_noise.unwrap());
    let local = hello("origin", ORIGIN_INCARNATION, EPOCH, true);
    let remote = hello("peer", PEER_INCARNATION, EPOCH, true);
    let (origin_hello, peer_hello) = tokio::join!(
        exchange_hello(&mut origin_stream, &mut origin_noise, &local),
        exchange_hello(&mut peer_stream, &mut peer_noise, &remote),
    );
    peer_hello.unwrap();
    let (driver, handle, _events) =
        SessionDriver::new(origin_stream, origin_noise, origin_hello.unwrap(), local);
    client.start_driver(driver).unwrap();
    handle
        .send(OutboundFrame {
            header_json: catalog_header(7),
            body: br#"{"modules":[]}"#.to_vec(),
        })
        .await
        .unwrap();
    timeout(GUARD, client.shutdown())
        .await
        .expect("shutdown did not finish");
    let mut assembler = FrameAssembler::new(1024 * 1024);
    let mut frames = Vec::new();
    loop {
        let mut plaintext = Vec::new();
        match timeout(
            GUARD,
            peer_noise.recv_chunk(&mut peer_stream, &mut plaintext),
        )
        .await
        .unwrap()
        {
            Ok(_) => frames.extend(assembler.feed(&plaintext).unwrap()),
            Err(_) => break,
        }
    }
    assert!(
        matches!(
            frames.as_slice(),
            [
                FedFrame { header: FedHeader::Catalog { generation: 7 }, .. },
                FedFrame { header: FedHeader::Bye { code, .. }, .. },
            ] if code == "fed_shutdown"
        ),
        "the peer read {frames:?}"
    );
}

/// Shutdown ends an installed leaf session with `fed_shutdown`: the leaf's
/// router does not fence the session before its driver has said goodbye.
#[tokio::test]
async fn shutdown_ends_a_leaf_session_with_fed_shutdown() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (opened, mut peer) = LeafPeer::connect(&client).await;
    peer.empty_catalog().await;
    let _session = timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
    timeout(GUARD, client.shutdown())
        .await
        .expect("shutdown did not finish");
    let closed = timeout(GUARD, async {
        loop {
            match peer.events.recv().await {
                Some(SessionEvent::Closed(reason)) => break Some(reason),
                None => break None,
                Some(_) => {}
            }
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(&closed, Some(CloseReason::PeerBye { code }) if code == "fed_shutdown"),
        "the leaf's peer saw {closed:?}"
    );
}

/// The peer's session ends with this reason.
async fn peer_close_reason(peer: &mut LeafPeer) -> Option<CloseReason> {
    timeout(GUARD, async {
        loop {
            match peer.events.recv().await {
                Some(SessionEvent::Closed(reason)) => break Some(reason),
                None => break None,
                Some(_) => {}
            }
        }
    })
    .await
    .unwrap()
}

/// Holds a stream's reads or writes until the test opens it again.
#[derive(Clone, Default)]
struct Gate(Arc<GateState>);

#[derive(Default)]
struct GateState {
    closed: std::sync::atomic::AtomicBool,
    waker: Mutex<Option<std::task::Waker>>,
    received_bytes: std::sync::atomic::AtomicUsize,
}

impl Gate {
    fn close(&self) {
        self.0
            .closed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn open(&self) {
        self.0
            .closed
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(waker) = self.0.waker.lock().unwrap().take() {
            waker.wake();
        }
    }

    fn poll_open(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        let closed = || self.0.closed.load(std::sync::atomic::Ordering::SeqCst);
        if !closed() {
            return std::task::Poll::Ready(());
        }
        *self.0.waker.lock().unwrap() = Some(cx.waker().clone());
        // Opened between the first check and storing the waker.
        if closed() {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    }
}

/// A leaf transport whose reads and writes the test can hold.
struct GatedStream {
    inner: DuplexStream,
    reads: Gate,
    writes: Gate,
}

impl tokio::io::AsyncRead for GatedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::ready!(self.reads.poll_open(cx));
        let before = buf.filled().len();
        let result = std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_read(cx, buf));
        self.reads.0.received_bytes.fetch_add(
            buf.filled().len() - before,
            std::sync::atomic::Ordering::Relaxed,
        );
        std::task::Poll::Ready(result)
    }
}

impl tokio::io::AsyncWrite for GatedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::ready!(self.writes.poll_open(cx));
        std::pin::Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Open a leaf session over a [`GatedStream`]; returns the session, the
/// peer, and the read and write gates.
async fn gated_leaf_session(client: &Arc<Client>) -> (OriginSession, LeafPeer, Gate, Gate) {
    gated_leaf_session_with_rekey(client, None).await
}

async fn gated_leaf_session_with_rekey(
    client: &Arc<Client>,
    rekey: Option<oneshot::Sender<fed_core::session::RekeyTrigger>>,
) -> (OriginSession, LeafPeer, Gate, Gate) {
    let ((local, leaf_noise), remote) = leaf_transport().await;
    let (reads, writes) = (Gate::default(), Gate::default());
    let local = GatedStream {
        inner: local,
        reads: reads.clone(),
        writes: writes.clone(),
    };
    let (opened, mut peer) = LeafPeer::connect_transport_with_rekey(
        client,
        (local, leaf_noise),
        remote,
        serving_hello(),
        rekey,
    )
    .await;
    peer.empty_catalog().await;
    let session = timeout(GUARD, opened).await.unwrap().unwrap().unwrap();
    (session, peer, reads, writes)
}

#[tokio::test]
async fn leaf_watch_notice_before_open_gets_protocol_bye() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut peer, _, _) = gated_leaf_session(&client).await;
    let mut watch = session
        .open_watch("remote", "get.watch", b"{}".to_vec())
        .await
        .unwrap();
    let FedHeader::Subscribe { id, .. } = peer.next_frame().await.header else {
        panic!("expected a subscribe");
    };
    peer.send(serde_json::json!({"type":"notice", "id":id}), b"unopened")
        .await;
    let reason = peer_close_reason(&mut peer).await;
    assert!(
        matches!(&reason, Some(CloseReason::PeerBye { code }) if code == "fed_protocol_violation"),
        "{reason:?}"
    );
    assert!(matches!(
        watch.next().await,
        Some(Err(WatchError::SessionClosed))
    ));
}

/// A shutdown that finds a bye already queued on the leaf session (as the
/// driver's owner queues `fed_shutdown` on shutdown) still waits for the
/// driver to write it. The leaf's router must not take the refusal of a
/// second bye as the end and fence the session while the first is unwritten.
#[tokio::test]
async fn leaf_shutdown_waits_for_a_bye_already_queued() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut peer, _reads, writes) = gated_leaf_session(&client).await;
    writes.close();
    session.handle.bye("fed_shutdown").await.unwrap();
    timeout(GUARD, async {
        while !session.handle.is_closed() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the driver did not take the bye");
    let shutdown = tokio::spawn({
        let client = Arc::clone(&client);
        async move { client.shutdown().await }
    });
    // Let the leaf's tasks react to the stop while the bye is held.
    tokio::time::sleep(Duration::from_millis(200)).await;
    writes.open();
    let closed = peer_close_reason(&mut peer).await;
    assert!(
        matches!(&closed, Some(CloseReason::PeerBye { code }) if code == "fed_shutdown"),
        "the leaf's peer saw {closed:?}"
    );
    timeout(GUARD, shutdown).await.unwrap().unwrap();
}

#[tokio::test]
async fn leaf_shutdown_with_pending_mutation_preserves_bye_and_unsettled_row() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let (session, mut peer, _, writes) = gated_leaf_session(&client).await;
    session.apply_catalog(10, br#"{"modules":[{"module_id":"remote","management":{"operations":[{"name":"put","kind":"mutate"}]}}]}"#).unwrap();
    let pending = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .call_mutating_with_verdict(
                    &session,
                    "remote",
                    OriginRequest::Unary {
                        surface: CallSurface::Management,
                        body: br#"{"method":"put","params":{}}"#.to_vec(),
                    },
                    in_turn(),
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    let FedHeader::Call { effect, .. } = peer.next_frame().await.header else {
        panic!("expected a mutation on the wire");
    };
    writes.close();
    let shutdown = tokio::spawn({
        let client = Arc::clone(&client);
        async move { client.shutdown().await }
    });
    let result = timeout(GUARD, pending).await.unwrap().unwrap();
    assert!(
        matches!(result, Err(OriginCallError::OutcomeUnknown { effect: actual, .. }) if actual == effect)
    );
    writes.open();
    let reason = peer_close_reason(&mut peer).await;
    assert!(
        matches!(&reason, Some(CloseReason::PeerBye { code }) if code == "fed_shutdown"),
        "{reason:?}"
    );
    timeout(GUARD, shutdown).await.unwrap().unwrap();
    let row = tokio::task::spawn_blocking(move || store.effect(&effect).unwrap().unwrap())
        .await
        .unwrap();
    assert!(matches!(row.state, SendLogState::Unsettled));
}

/// A notice the leaf has already read when shutdown starts still reaches its
/// watch: the leaf keeps routing what its driver delivers until Closed,
/// instead of dropping it while it waits.
#[tokio::test]
async fn leaf_shutdown_still_routes_what_was_already_read() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, peer, reads, _writes) = gated_leaf_session(&client).await;
    let mut peer = peer;
    let mut watch = session
        .open_watch("remote", "get.watch", b"{}".to_vec())
        .await
        .unwrap();
    assert!(matches!(
        peer.next_frame().await.header,
        FedHeader::Subscribe { id: 1, .. }
    ));
    peer.send(serde_json::json!({"type":"open", "id":1}), &[])
        .await;
    reads.close();
    peer.send(serde_json::json!({"type":"notice", "id":1}), br#"{"n":42}"#)
        .await;
    // Let the notice reach the leaf's transport while its reads are held.
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The leaf's driver reads the notice and queues it for the router just
    // before the stop reaches the router.
    reads.open();
    let shutdown = tokio::spawn({
        let client = Arc::clone(&client);
        async move { client.shutdown().await }
    });
    assert_eq!(
        timeout(GUARD, watch.next())
            .await
            .unwrap()
            .map(|item| item.ok()),
        Some(Some(br#"{"n":42}"#.to_vec())),
        "the notice must reach the watch before it ends"
    );
    timeout(GUARD, shutdown).await.unwrap().unwrap();
}
