use std::{num::NonZeroU64, time::SystemTime};

use async_trait::async_trait;
use cortexkit_fed_client::{
    control::{relay_control_channel, RegistryMirror, RelayControlHandle},
    proof::{
        AppProof, PairingProof, PairingProofOutcome, ProofChallenge, ProofError, SessionProof,
    },
    remote_pairing::{
        PairingDetails, PairingFailure, PairingHandle, PairingHooks, PairingReceipt, PairingRecord,
        PairingStart, PairingStartError, PairingState, PairingStatus, PairingTarget, RemotePairing,
        RemotePairingStore,
    },
    LeafDialConfig,
};
use fed_core::{
    frame::HelloAnnouncement,
    pairing::remote_pairing_trial,
    rdv::{ClientMessage, DecimalString, PipeSide, ServerMessage},
    remote_pair::{
        self, Attestation, Binding, ByeCode, Class, ConfirmerName, Decision, Exchange, Frame, Hash,
        Mode, Outcome, Purpose, Window,
    },
    session::{exchange_hello_announcing, send_standalone_frame_bounded},
    transport::{initiate_remote_pairing, read_handshake_record},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{
    dial_ordinary::{accept_pipe, ordered_keys, ticket},
    scripted_cloud::{send_server, CloudScript},
    *,
};

#[path = "batch.rs"]
mod batch_tests;

const TARGET_MACHINE_ID: MachineId = [0xa5; 16];

impl<const MACHINE_IDS: bool> MemoryStore<MACHINE_IDS> {
    fn replace_pairing_record(
        &self,
        expected: &PairingRecord,
        next: Option<PairingRecord>,
    ) -> Result<bool, StoreError> {
        if matches!(next, Some(PairingRecord::Consumed(_))) {
            if let Some(pause) = self.next_pair_consume_pause.lock().unwrap().take() {
                pause.entered.send(()).unwrap();
                self.runtime.block_on(pause.resume).unwrap();
            }
        }
        let mut state = self.state.lock().unwrap();
        let target = expected.start().target;
        if state.pairing.get(&target) != Some(expected)
            || (next.is_some() && state.is_removed(target))
        {
            return Ok(false);
        }
        let matched = matches!(next, Some(PairingRecord::Matched(_)));
        if let Some(next) = next {
            assert_eq!(next.start().target, target);
            state.pairing.insert(target, next);
        } else {
            state.pairing.remove(&target);
        }
        drop(state);
        if matched {
            if let Some(pause) = self.next_pair_match_pause.lock().unwrap().take() {
                pause.entered.send(()).unwrap();
                self.runtime.block_on(pause.resume).unwrap();
            }
        }
        Ok(true)
    }

    fn commit_grant(
        &self,
        receipt: &PairingReceipt,
        machine_id: Option<&MachineId>,
    ) -> Result<bool, StoreError> {
        if let Some(pause) = self.next_pair_commit_pause.lock().unwrap().take() {
            pause.entered.send(()).unwrap();
            self.runtime.block_on(pause.resume).unwrap();
        }
        if self
            .fail_next_pair_commit
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Backend("injected pin write failure".into()));
        }
        let mut state = self.state.lock().unwrap();
        if state.pairing.get(&receipt.start.target) != Some(&PairingRecord::Matched(*receipt))
            || !receipt.is_unexpired()
            || state.is_removed(receipt.start.target)
        {
            return Ok(false);
        }
        let target = receipt.start.target;
        state.pins.insert(target);
        if let Some(&id) = machine_id {
            state.machine_ids.insert(target, id);
        } else {
            state.machine_ids.remove(&target);
        }
        state.pairing.remove(&target);
        Ok(true)
    }
}

macro_rules! pairing_store_methods {
    () => {
        fn begin_pairing(&self, start: PairingStart) -> Result<(), StoreError> {
            self.runtime.block_on(std::future::ready(()));
            self.state
                .lock()
                .unwrap()
                .pairing
                .insert(start.target, PairingRecord::Pending(start));
            Ok(())
        }

        fn begin_batch_pairing(&self, start: PairingStart) -> Result<bool, StoreError> {
            let mut state = self.state.lock().unwrap();
            if state.is_removed(start.target) || state.tombstone_lookup_failed {
                return Err(StoreError::Backend("target is not admitted".into()));
            }
            if state.pins.contains(&start.target)
                || matches!(
                    state.pairing.get(&start.target),
                    Some(PairingRecord::Matched(_))
                )
            {
                return Ok(false);
            }
            state
                .pairing
                .insert(start.target, PairingRecord::Pending(start));
            Ok(true)
        }

        fn pairing_record(&self, target: PublicKey) -> Result<Option<PairingRecord>, StoreError> {
            self.runtime.block_on(std::future::ready(()));
            Ok(self.state.lock().unwrap().pairing.get(&target).cloned())
        }

        fn replace_pairing(
            &self,
            expected: &PairingRecord,
            next: Option<PairingRecord>,
        ) -> Result<bool, StoreError> {
            self.replace_pairing_record(expected, next)
        }

        fn commit_pairing_grant(&self, receipt: &PairingReceipt) -> Result<bool, StoreError> {
            self.commit_grant(receipt, None)
        }
    };
}

impl RemotePairingStore for MemoryStore<false> {
    pairing_store_methods!();
}

impl RemotePairingStore for MemoryStore {
    pairing_store_methods!();

    fn commit_pairing_grant_with_machine_id(
        &self,
        receipt: &PairingReceipt,
        machine_id: Option<&MachineId>,
    ) -> Result<bool, StoreError> {
        self.commit_grant(receipt, machine_id)
    }
}

type Prompt = (PairingDetails, oneshot::Sender<Decision>);

struct Hooks {
    prompt: mpsc::UnboundedSender<Prompt>,
    attest: mpsc::UnboundedSender<Hash>,
    proof: Mutex<PairingProof>,
    settled: Mutex<Vec<(PublicKey, PairingProofOutcome, bool)>>,
    store: Arc<MemoryStore>,
}

#[async_trait]
impl PairingHooks for Hooks {
    async fn confirm(&self, details: PairingDetails) -> Decision {
        let (decision, received) = oneshot::channel();
        let _ = self.prompt.send((details, decision));
        received.await.unwrap_or(Decision::Decline)
    }
}

#[async_trait]
impl AppProof for Hooks {
    async fn pairing_proof(
        &self,
        _: PublicKey,
        challenge: ProofChallenge,
    ) -> Result<Option<PairingProof>, ProofError> {
        self.attest.send(challenge.client_data_hash()).unwrap();
        Ok(Some(self.proof.lock().unwrap().clone()))
    }

    async fn pairing_proof_settled(
        &self,
        computer: PublicKey,
        _: ProofChallenge,
        outcome: PairingProofOutcome,
    ) {
        // Finishing late shows that the pairing waits for the app.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let pinned = self.store.is_pinned(computer).unwrap();
        self.settled
            .lock()
            .unwrap()
            .push((computer, outcome, pinned));
    }

    async fn session_proof(
        &self,
        _: PublicKey,
        _: ProofChallenge,
    ) -> Result<Option<SessionProof>, ProofError> {
        Ok(None)
    }
}

struct Fixture {
    leaf: DeviceKeypair,
    peer: DeviceKeypair,
    engine: Arc<Client>,
    store: Arc<MemoryStore>,
    hooks: Arc<Hooks>,
    prompts: mpsc::UnboundedReceiver<Prompt>,
    attestations: mpsc::UnboundedReceiver<Hash>,
}

impl Fixture {
    fn new() -> Self {
        let (peer, leaf) = ordered_keys();
        let store = MemoryStore::new();
        let (prompt, prompts) = mpsc::unbounded_channel();
        let (attest, attestations) = mpsc::unbounded_channel();
        let hooks = Arc::new(Hooks {
            prompt,
            attest,
            proof: Mutex::new(PairingProof::AppAttest {
                key_id: [7; 32],
                attestation: vec![1, 2, 3],
            }),
            settled: Mutex::default(),
            store: Arc::clone(&store),
        });
        let engine = Arc::new(Client::new(Arc::clone(&store)).with_proof(hooks.clone()));
        Self {
            leaf,
            peer,
            engine,
            store,
            hooks,
            prompts,
            attestations,
        }
    }

    fn client(&self, relay: Option<RelayControlHandle>) -> RemotePairing<MemoryStore> {
        RemotePairing::new(
            Arc::clone(&self.engine),
            Arc::new(self.leaf.clone()),
            relay.map(|relay| {
                (
                    relay,
                    Arc::new(self.leaf.clone()) as Arc<dyn fed_core::identity::CloudSigner>,
                )
            }),
            self.hooks.clone(),
        )
    }

    fn target(&self, listener: Option<&TcpListener>) -> PairingTarget {
        PairingTarget {
            key: self.peer.public(),
            name: "selected target".into(),
            direct: listener
                .map(|l| vec![l.local_addr().unwrap().to_string()])
                .unwrap_or_default(),
            relay: listener.is_none(),
        }
    }

    fn pinned(&self) -> bool {
        self.store.is_pinned(self.peer.public()).unwrap()
    }

    fn record(&self) -> Option<PairingRecord> {
        self.store
            .state
            .lock()
            .unwrap()
            .pairing
            .get(&self.peer.public())
            .cloned()
    }

    async fn answer(&mut self, expected: remote_pair::Code, answer: Decision) {
        let (details, decision) = guarded(self.prompts.recv()).await.unwrap();
        assert_eq!(details.code, expected);
        assert_eq!(details.target_fingerprint, self.peer.public().fingerprint());
        assert_eq!(details.target_name, "selected target");
        assert_eq!(details.confirmer_name, "Example \"C\" \\ café");
        decision.send(answer).unwrap();
    }
}

async fn guarded<T>(future: impl std::future::Future<Output = T>) -> T {
    timeout(GUARD, future)
        .await
        .expect("scripted pairing stalled")
}

async fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn terminal(handle: &PairingHandle) -> PairingState {
    let mut states = handle.states();
    let observed = guarded(states.wait_for(|state| {
        matches!(
            state,
            PairingState::Granted
                | PairingState::NotGranted { .. }
                | PairingState::ResultNotReceived { .. }
                | PairingState::Cancelled
        )
    }))
    .await
    .unwrap()
    .clone();
    observed
}

fn denied(reason: PairingFailure) -> PairingState {
    PairingState::NotGranted {
        reason,
        retry_after: None,
    }
}

fn binding(class: Class) -> Binding {
    Binding {
        window: Window {
            id: [12; 16],
            generation: NonZeroU64::new(9_007_199_254_740_993).unwrap(),
        },
        class,
        confirmer_key: *DeviceKeypair::generate().unwrap().public().as_bytes(),
        confirmer_name: ConfirmerName::new("Example \"C\" \\ café".into()).unwrap(),
    }
}

struct Target<S> {
    stream: S,
    noise: NoiseSession,
}

impl Target<TcpStream> {
    async fn direct(listener: &TcpListener, fixture: &Fixture, purpose: Purpose) -> Self {
        let (stream, _) = guarded(listener.accept()).await.unwrap();
        Self::respond(
            stream,
            &fixture.peer,
            fixture.leaf.public(),
            purpose,
            Mode::Direct,
        )
        .await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Target<S> {
    async fn respond(
        mut stream: S,
        key: &DeviceKeypair,
        device: PublicKey,
        purpose: Purpose,
        mode: Mode,
    ) -> Self {
        let m1 = guarded(read_handshake_record::<96>(&mut stream))
            .await
            .unwrap();
        let trial = remote_pairing_trial(&m1, Arc::new(key.clone()), purpose, mode)
            .unwrap()
            .unwrap();
        assert_eq!(trial.initiator_static, device);
        let noise = guarded(trial.finish().unwrap().send_message2(&mut stream))
            .await
            .unwrap();
        Self { stream, noise }
    }

    async fn send(&mut self, frame: Frame) {
        self.send_bytes(&frame.encode()).await;
    }

    async fn send_bytes(&mut self, bytes: &[u8]) {
        send_standalone_frame_bounded(
            &mut self.stream,
            &mut self.noise,
            bytes,
            Instant::now() + GUARD,
        )
        .await
        .unwrap();
    }

    async fn read(&mut self) -> Frame {
        let mut bytes = Vec::new();
        guarded(self.noise.recv_chunk(&mut self.stream, &mut bytes))
            .await
            .unwrap();
        Frame::decode(&bytes).unwrap()
    }

    async fn read_phone_attestation(&mut self) -> Frame {
        let mut bytes = Vec::new();
        guarded(self.noise.recv_chunk(&mut self.stream, &mut bytes))
            .await
            .unwrap();
        let mut decoder = remote_pair::Decoder::new();
        decoder.open_attestation_slot(Class::Phone).unwrap();
        let (used, Some(remote_pair::ReceivedFrame::Frame(frame))) = decoder.feed(&bytes).unwrap()
        else {
            panic!("expected a complete attestation frame")
        };
        assert_eq!(used, bytes.len());
        frame
    }

    async fn expect_no_frame_yet(&mut self) {
        let mut bytes = Vec::new();
        assert!(
            timeout(ABSENCE, self.noise.recv_chunk(&mut self.stream, &mut bytes))
                .await
                .is_err()
        );
        assert!(bytes.is_empty());
    }

    async fn expect_closed(&mut self) {
        let mut bytes = Vec::new();
        assert!(guarded(self.noise.recv_chunk(&mut self.stream, &mut bytes))
            .await
            .is_err());
        assert!(bytes.is_empty());
    }

    async fn start_exchange(&mut self, class: Class) -> (Binding, Hash, Hash) {
        let binding = binding(class);
        self.expect_no_frame_yet().await;
        self.send(Frame::Window(binding.clone())).await;
        let Frame::Commit(commit) = self.read().await else {
            panic!("expected D commitment")
        };
        let nonce_r = [24; 32];
        self.send(Frame::Nonce(nonce_r)).await;
        (binding, commit, nonce_r)
    }

    async fn finish_exchange(
        &mut self,
        fixture: &Fixture,
        mode: Mode,
        inputs: (Binding, Hash, Hash),
    ) -> remote_pair::Attempt {
        let Frame::Reveal(nonce_i) = self.read().await else {
            panic!("expected D reveal")
        };
        let (binding, commit, nonce_r) = inputs;
        let device = fixture.leaf.public();
        let peer = fixture.peer.public();
        let handshake_hash = self.noise.handshake_hash();
        let exchange = Exchange {
            binding: &binding,
            device_key: device.as_bytes(),
            target_key: peer.as_bytes(),
            mode,
            handshake_hash: &handshake_hash,
        };
        assert!(exchange.verify_reveal(&commit, &nonce_r, &nonce_i));
        remote_pair::Attempt {
            window: binding.window,
            transcript_hash: exchange.transcript_hash(&commit, &nonce_r, &nonce_i),
        }
    }
}

#[tokio::test]
async fn d_role_direct_consumes_before_reveal_and_pins_after_durable_ack() {
    let mut fixture = Fixture::new();
    let listener = listen().await;
    let target = fixture.target(Some(&listener));
    let ordinary = LeafDialConfig {
        identity: Arc::new(fixture.leaf.clone()),
        device_name: "leaf".into(),
        app_version: None,
        peer: target.key,
        direct: target.direct.clone().into(),
        relay: None,
        max_body_bytes: fed_core::profile::DEFAULT_MAX_BODY_BYTES,
    };
    assert!(matches!(
        fixture.engine.dial_leaf(&ordinary).await,
        Err(LeafSessionError::NotAdmitted)
    ));
    assert!(timeout(ABSENCE, listener.accept()).await.is_err());

    let client = fixture.client(None);
    let handle = client.start(target, Class::App).await.unwrap();
    let mut peer = Target::direct(&listener, &fixture, Purpose::Pair).await;
    let (consuming, consume) = MemoryStore::pause_commit(&fixture.store.next_pair_consume_pause);
    let inputs = peer.start_exchange(Class::App).await;
    guarded(consuming).await.unwrap();
    assert!(matches!(fixture.record(), Some(PairingRecord::Claimed(_))));
    peer.expect_no_frame_yet().await;
    consume.send(()).unwrap();
    let attempt = peer.finish_exchange(&fixture, Mode::Direct, inputs).await;
    assert!(matches!(fixture.record(), Some(PairingRecord::Consumed(_))));
    fixture
        .answer(
            remote_pair::code(&attempt.transcript_hash),
            Decision::Confirm,
        )
        .await;
    assert_eq!(
        peer.read().await,
        Frame::Match(true),
        "app may not send its configured proof"
    );
    assert!(fixture.attestations.try_recv().is_err());
    assert!(
        matches!(fixture.record(), Some(PairingRecord::Matched(receipt)) if receipt.attempt == attempt)
    );
    assert!(!fixture.pinned());
    let (committing, commit) = MemoryStore::pause_commit(&fixture.store.next_pair_commit_pause);
    peer.send(Frame::Result(Outcome::Granted {
        target_key: *fixture.peer.public().as_bytes(),
        machine_id: Some(TARGET_MACHINE_ID),
    }))
    .await;
    guarded(committing).await.unwrap();
    assert!(!fixture.pinned());
    let key = fixture.peer.public();
    assert_eq!(fixture.engine.peer_machine_id(key).await.unwrap(), None);
    assert_eq!(*handle.states().borrow(), PairingState::AwaitingGrant);
    assert!(timeout(ABSENCE, fixture.engine.shutdown()).await.is_err());
    commit.send(()).unwrap();
    assert_eq!(terminal(&handle).await, PairingState::Granted);
    fixture.engine.shutdown().await;
    assert!(fixture.pinned());
    assert!(fixture.record().is_none());
    let engine = Client::new(Arc::clone(&fixture.store));
    assert_eq!(
        engine.peer_machine_id(key).await.unwrap(),
        Some(TARGET_MACHINE_ID)
    );

    open_session_named(&fixture, &engine, &"01".repeat(16)).await;
    assert_eq!(
        engine.peer_machine_id(key).await.unwrap(),
        Some(TARGET_MACHINE_ID)
    );
    engine.shutdown().await;
}

/// Open a session with the computer, whose hello says that its machine id is `name`.
async fn open_session_named(fixture: &Fixture, engine: &Client, name: &str) {
    let ((local, leaf_noise), (mut remote, mut server_noise)) = leaf_transport_with_keys(
        Arc::new(fixture.leaf.clone()),
        Arc::new(fixture.peer.clone()),
    )
    .await;
    let announcement = HelloAnnouncement {
        machine_id: Some(name.into()),
        ..HelloAnnouncement::default()
    };
    let ours = serving_hello();
    let (session, server) = guarded(async {
        tokio::join!(
            engine.open_leaf_session(local, leaf_noise, "leaf".into()),
            exchange_hello_announcing(&mut remote, &mut server_noise, &ours, &announcement),
        )
    })
    .await;
    server.unwrap();
    session.expect("a mismatched name must not refuse a session");
}

/// A pairing by QR code can't carry the computer's machine id, so the first hello gives it.
#[tokio::test]
async fn a_pairing_without_a_machine_name_takes_the_one_of_the_first_hello() {
    let fixture = Fixture::new();
    let key = fixture.peer.public();
    fixture.store.pin_peer(key).unwrap();
    let engine = Client::new(Arc::clone(&fixture.store));
    for name in ["01", "02"] {
        open_session_named(&fixture, &engine, &name.repeat(16)).await;
        assert_eq!(engine.peer_machine_id(key).await.unwrap(), Some([1; 16]));
    }
    engine.shutdown().await;
}

#[tokio::test]
async fn d_role_class_mismatch_is_consumed_before_bye() {
    let mut fixture = Fixture::new();
    let listener = listen().await;
    let client = fixture.client(None);
    let handle = client
        .start(fixture.target(Some(&listener)), Class::App)
        .await
        .unwrap();
    let mut peer = Target::direct(&listener, &fixture, Purpose::Pair).await;
    let (consuming, consume) = MemoryStore::pause_commit(&fixture.store.next_pair_consume_pause);
    peer.send(Frame::Window(binding(Class::Phone))).await;
    guarded(consuming).await.unwrap();
    assert!(matches!(fixture.record(), Some(PairingRecord::Pending(_))));
    peer.expect_no_frame_yet().await;
    consume.send(()).unwrap();
    assert_eq!(peer.read().await, Frame::Bye(ByeCode::ClassNotAllowed));
    assert_eq!(
        terminal(&handle).await,
        denied(PairingFailure::ClassNotAllowed)
    );
    assert!(matches!(fixture.record(), Some(PairingRecord::Consumed(_))));
    assert!(fixture.prompts.try_recv().is_err());
    assert!(!fixture.pinned());
}

#[tokio::test]
async fn d_role_target_relay_consumes_before_nonce_and_calls_phone_attestation_once() {
    let mut fixture = Fixture::new();
    let pipe = listen().await;
    let (control, _held) = relay_control_channel();
    let client = fixture.client(Some(control));
    let handle = client
        .start(fixture.target(None), Class::Phone)
        .await
        .unwrap();
    let route = client
        .route_relay(ticket(&pipe, fixture.peer.public()))
        .unwrap();
    let mut stream = guarded(accept_pipe(&pipe)).await;
    let noise = guarded(initiate_remote_pairing(
        &mut stream,
        Arc::new(fixture.peer.clone()),
        fixture.leaf.public(),
        Purpose::Pair,
        Mode::TargetRelay,
    ))
    .await
    .unwrap();
    let mut peer = Target { stream, noise };
    let binding = binding(Class::Phone);
    peer.send(Frame::Window(binding.clone())).await;
    peer.expect_no_frame_yet().await;
    assert!(matches!(fixture.record(), Some(PairingRecord::Pending(_))));
    let nonce_i = [42; 32];
    let d = fixture.leaf.public();
    let t = fixture.peer.public();
    let handshake_hash = peer.noise.handshake_hash();
    let exchange = Exchange {
        binding: &binding,
        device_key: d.as_bytes(),
        target_key: t.as_bytes(),
        mode: Mode::TargetRelay,
        handshake_hash: &handshake_hash,
    };
    let commit = exchange.commitment(&nonce_i);
    let (consuming, consume) = MemoryStore::pause_commit(&fixture.store.next_pair_consume_pause);
    peer.send(Frame::Commit(commit)).await;
    guarded(consuming).await.unwrap();
    peer.expect_no_frame_yet().await;
    let no_pipe = listen().await;
    let retry = client.route_relay(ticket(&no_pipe, t)).unwrap();
    assert!(!guarded(retry).await.unwrap().unwrap());
    assert!(timeout(ABSENCE, no_pipe.accept()).await.is_err());
    consume.send(()).unwrap();
    let Frame::Nonce(nonce_r) = peer.read().await else {
        panic!("expected D nonce")
    };
    assert!(matches!(fixture.record(), Some(PairingRecord::Consumed(_))));
    peer.send(Frame::Reveal(nonce_i)).await;
    assert_eq!(
        guarded(fixture.attestations.recv()).await.unwrap(),
        remote_pair::attestation_client_data_hash(&handshake_hash)
    );
    assert_eq!(
        peer.read_phone_attestation().await,
        Frame::Attestation(Attestation::new([7; 32], vec![1, 2, 3]).unwrap())
    );
    fixture
        .answer(
            remote_pair::code(&exchange.transcript_hash(&commit, &nonce_r, &nonce_i)),
            Decision::Confirm,
        )
        .await;
    assert_eq!(peer.read().await, Frame::Match(true));
    peer.send(Frame::Result(Outcome::Granted {
        target_key: *t.as_bytes(),
        machine_id: None,
    }))
    .await;
    assert_eq!(terminal(&handle).await, PairingState::Granted);
    assert_eq!(fixture.engine.peer_machine_id(t).await.unwrap(), None);
    assert!(guarded(route).await.unwrap().unwrap());
    assert!(fixture.pinned());
    assert!(fixture.attestations.try_recv().is_err());
    // The app had finished with its key before the target was pinned.
    assert_eq!(
        *fixture.hooks.settled.lock().unwrap(),
        [(t, PairingProofOutcome::Accepted, false)]
    );
}

/// The target must be the computer being paired, the proof must come before the
/// code, and the app hears of the end before the pairing is over.
#[tokio::test]
async fn d_role_android_proof_precedes_the_code_and_is_settled_by_each_end() {
    for (end, outcome) in [
        ("decline", PairingProofOutcome::Refused),
        ("bye before the match", PairingProofOutcome::Refused),
        ("not granted", PairingProofOutcome::Refused),
        ("lost result", PairingProofOutcome::Unknown),
        ("cancel after the match", PairingProofOutcome::Unknown),
        ("granted", PairingProofOutcome::Accepted),
    ] {
        let mut fixture = Fixture::new();
        let android = PairingProof::AndroidKey {
            chain: vec![vec![1; 900], vec![2; 900]],
        };
        *fixture.hooks.proof.lock().unwrap() = android.clone();
        let listener = listen().await;
        let client = fixture.client(None);
        let handle = client
            .start(fixture.target(Some(&listener)), Class::Phone)
            .await
            .unwrap();
        let mut states = handle.states();
        let mut peer = Target::direct(&listener, &fixture, Purpose::Pair).await;
        let inputs = peer.start_exchange(Class::Phone).await;
        let attempt = peer.finish_exchange(&fixture, Mode::Direct, inputs).await;
        let mut bytes = Vec::new();
        guarded(peer.noise.recv_chunk(&mut peer.stream, &mut bytes))
            .await
            .unwrap();
        assert_eq!(bytes, android.frame().unwrap(), "{end}");
        let details = guarded(
            states.wait_for(|state| matches!(state, PairingState::AwaitingConfirmation(_))),
        );
        details.await.unwrap();

        let target_key = *fixture.peer.public().as_bytes();
        let code = remote_pair::code(&attempt.transcript_hash);
        match end {
            "decline" => fixture.answer(code, Decision::Decline).await,
            "bye before the match" => peer.send(Frame::Bye(ByeCode::Expired)).await,
            _ => {
                fixture.answer(code, Decision::Confirm).await;
                assert_eq!(peer.read().await, Frame::Match(true), "{end}");
            }
        }
        match end {
            "not granted" => peer.send(Frame::Result(Outcome::NotGranted)).await,
            "lost result" => peer.stream.shutdown().await.unwrap(),
            "cancel after the match" => handle.cancel(),
            "granted" => {
                peer.send(Frame::Result(Outcome::Granted {
                    target_key,
                    machine_id: None,
                }))
                .await;
            }
            _ => {}
        }
        let state = terminal(&handle).await;
        assert_eq!(
            *fixture.hooks.settled.lock().unwrap(),
            [(fixture.peer.public(), outcome, false)],
            "{end}: {state:?}"
        );
        assert_eq!(fixture.pinned(), end == "granted", "{end}");
    }
}

#[tokio::test]
async fn d_role_side_b_hold_without_commit_excludes_second_message2_then_releases() {
    let fixture = Fixture::new();
    let (control, _held) = relay_control_channel();
    let client = fixture.client(Some(control));
    let handle = client
        .start(fixture.target(None), Class::App)
        .await
        .unwrap();
    let first_pipe = listen().await;
    let first = client
        .route_relay(ticket(&first_pipe, fixture.peer.public()))
        .unwrap();
    let mut stream = guarded(accept_pipe(&first_pipe)).await;
    let noise = guarded(initiate_remote_pairing(
        &mut stream,
        Arc::new(fixture.peer.clone()),
        fixture.leaf.public(),
        Purpose::Pair,
        Mode::TargetRelay,
    ))
    .await
    .unwrap();
    let mut held = Target { stream, noise };
    held.send(Frame::Window(binding(Class::App))).await;
    held.expect_no_frame_yet().await;

    let second_pipe = listen().await;
    let second = client
        .route_relay(ticket(&second_pipe, fixture.peer.public()))
        .unwrap();
    let mut stream = guarded(accept_pipe(&second_pipe)).await;
    assert!(guarded(initiate_remote_pairing(
        &mut stream,
        Arc::new(fixture.peer.clone()),
        fixture.leaf.public(),
        Purpose::Pair,
        Mode::TargetRelay
    ))
    .await
    .is_err());
    assert!(!guarded(second).await.unwrap().unwrap());
    assert_eq!(
        fixture.record(),
        Some(PairingRecord::Pending(handle.attempt_ref()))
    );

    // Closing before the authenticated commit does not claim the device's start.
    drop(held);
    assert!(guarded(first).await.unwrap().unwrap());
    let next_pipe = listen().await;
    let next = client
        .route_relay(ticket(&next_pipe, fixture.peer.public()))
        .unwrap();
    let mut stream = guarded(accept_pipe(&next_pipe)).await;
    let noise = guarded(initiate_remote_pairing(
        &mut stream,
        Arc::new(fixture.peer.clone()),
        fixture.leaf.public(),
        Purpose::Pair,
        Mode::TargetRelay,
    ))
    .await
    .unwrap();
    let mut peer = Target { stream, noise };
    peer.send(Frame::Window(binding(Class::Phone))).await;
    assert_eq!(peer.read().await, Frame::Bye(ByeCode::ClassNotAllowed));
    assert_eq!(
        terminal(&handle).await,
        denied(PairingFailure::ClassNotAllowed)
    );
    assert!(guarded(next).await.unwrap().unwrap());
    assert!(!fixture.pinned());
}

#[tokio::test]
async fn d_role_replacement_never_redeems_a_grant_for_persisted_pending_start() {
    let fixture = Fixture::new();
    let (control, _held) = relay_control_channel();
    let client = fixture.client(Some(control));
    let old = client
        .start(fixture.target(None), Class::App)
        .await
        .unwrap();
    assert_eq!(
        fixture.record(),
        Some(PairingRecord::Pending(old.attempt_ref()))
    );
    fixture.engine.shutdown().await;
    assert_eq!(terminal(&old).await, PairingState::Cancelled);
    assert!(matches!(fixture.record(), Some(PairingRecord::Pending(_))));
    let next = RemotePairing::new(
        Arc::new(Client::new(Arc::clone(&fixture.store))),
        Arc::new(fixture.leaf.clone()),
        Some((relay_control_channel().0, Arc::new(fixture.leaf.clone()))),
        fixture.hooks.clone(),
    );
    let listener = listen().await;
    let route = next
        .route_relay(ticket(&listener, fixture.peer.public()))
        .unwrap();
    assert!(!guarded(route).await.unwrap().unwrap());
    assert!(next.receipt(fixture.peer.public()).await.unwrap().is_none());
    assert_eq!(
        next.status(&fixture.target(Some(&listener)), old.attempt_ref())
            .await,
        PairingStatus::Unknown
    );
    assert!(timeout(ABSENCE, listener.accept()).await.is_err());
}

#[tokio::test]
async fn d_role_busy_decline_and_cancel_do_not_publish_a_pin() {
    for cancelled in [false, true] {
        let mut fixture = Fixture::new();
        let listener = listen().await;
        let client = fixture.client(None);
        let target = fixture.target(Some(&listener));
        let handle = client.start(target.clone(), Class::App).await.unwrap();
        let mut peer = Target::direct(&listener, &fixture, Purpose::Pair).await;
        let inputs = peer.start_exchange(Class::App).await;
        peer.finish_exchange(&fixture, Mode::Direct, inputs).await;
        let (_, decision) = guarded(fixture.prompts.recv()).await.unwrap();
        assert!(matches!(
            client.start(target, Class::Phone).await,
            Err(PairingStartError::Busy)
        ));
        if cancelled {
            handle.cancel();
            peer.expect_closed().await;
            assert_eq!(terminal(&handle).await, PairingState::Cancelled);
            assert!(decision.send(Decision::Confirm).is_err());
        } else {
            drop(decision);
            assert_eq!(peer.read().await, Frame::Match(false));
            assert_eq!(terminal(&handle).await, denied(PairingFailure::Declined));
        }
        assert!(!fixture.pinned());
        assert!(client
            .receipt(fixture.peer.public())
            .await
            .unwrap()
            .is_none());
    }
}

async fn lose_final_frame(
    fixture: &mut Fixture,
    client: &RemotePairing<MemoryStore>,
    listener: &TcpListener,
) -> PairingReceipt {
    let handle = client
        .start(fixture.target(Some(listener)), Class::App)
        .await
        .unwrap();
    let mut peer = Target::direct(listener, fixture, Purpose::Pair).await;
    let inputs = peer.start_exchange(Class::App).await;
    let attempt = peer.finish_exchange(fixture, Mode::Direct, inputs).await;
    fixture
        .answer(
            remote_pair::code(&attempt.transcript_hash),
            Decision::Confirm,
        )
        .await;
    assert_eq!(peer.read().await, Frame::Match(true));
    drop(peer);
    // The match was recorded and the receipt kept: the result was not
    // received, so the app can offer Check status.
    assert_eq!(
        terminal(&handle).await,
        PairingState::ResultNotReceived {
            reason: Some(PairingFailure::Transport)
        }
    );
    let receipt = client
        .receipt(fixture.peer.public())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.start, handle.attempt_ref());
    assert_eq!(receipt.attempt, attempt);
    assert!(!fixture.pinned());
    receipt
}

#[tokio::test]
async fn d_role_status_after_lost_result_recovers_receipt_across_handover() {
    let mut fixture = Fixture::new();
    let listener = listen().await;
    let old = fixture.client(None);
    let receipt = lose_final_frame(&mut fixture, &old, &listener).await;
    fixture.engine.shutdown().await;
    fixture.engine = Arc::new(Client::new(Arc::clone(&fixture.store)));
    let client = fixture.client(None);
    let target = fixture.target(Some(&listener));
    let server = answer_status_grant(&listener, &fixture, receipt);
    let (answer, ()) =
        guarded(async { tokio::join!(client.status(&target, receipt.start), server) }).await;
    assert_eq!(answer, PairingStatus::Granted);
    assert!(fixture.pinned());
    assert_eq!(
        fixture.engine.peer_machine_id(target.key).await.unwrap(),
        Some(TARGET_MACHINE_ID)
    );
    assert!(client
        .receipt(fixture.peer.public())
        .await
        .unwrap()
        .is_none());
}

async fn answer_status_grant(listener: &TcpListener, fixture: &Fixture, receipt: PairingReceipt) {
    let mut peer = Target::direct(listener, fixture, Purpose::Status).await;
    assert_eq!(peer.read().await, Frame::Status(receipt.attempt));
    peer.send(Frame::Result(Outcome::Granted {
        target_key: *fixture.peer.public().as_bytes(),
        machine_id: Some(TARGET_MACHINE_ID),
    }))
    .await;
}

#[tokio::test]
async fn d_role_legacy_grant_commit_still_pins_without_a_machine_id() {
    let mut fixture = Fixture::new();
    let listener = listen().await;
    let old = fixture.client(None);
    let receipt = lose_final_frame(&mut fixture, &old, &listener).await;
    fixture.engine.shutdown().await;

    let legacy = MemoryStore::<false>::make();
    legacy
        .state
        .lock()
        .unwrap()
        .pairing
        .insert(receipt.start.target, PairingRecord::Matched(receipt));
    let engine = Arc::new(ClientCoordinator::new(Arc::clone(&legacy)));
    let client = RemotePairing::new(
        Arc::clone(&engine),
        Arc::new(fixture.leaf.clone()),
        None,
        fixture.hooks.clone(),
    );
    let target = fixture.target(Some(&listener));
    let (answer, ()) = guarded(async {
        tokio::join!(
            client.status(&target, receipt.start),
            answer_status_grant(&listener, &fixture, receipt)
        )
    })
    .await;
    assert_eq!(answer, PairingStatus::Granted);
    assert!(legacy.is_pinned(target.key).unwrap());
    assert_eq!(engine.peer_machine_id(target.key).await.unwrap(), None);
    assert!(client
        .receipt(fixture.peer.public())
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn d_role_status_grant_cannot_pin_after_a_new_start() {
    let mut fixture = Fixture::new();
    let listener = listen().await;
    let client = fixture.client(None);
    let receipt = lose_final_frame(&mut fixture, &client, &listener).await;
    let target = fixture.target(Some(&listener));
    let server = async {
        let mut peer = Target::direct(&listener, &fixture, Purpose::Status).await;
        assert_eq!(peer.read().await, Frame::Status(receipt.attempt));
        let next = client
            .start(fixture.target(None), Class::App)
            .await
            .unwrap();
        assert_eq!(
            fixture.record(),
            Some(PairingRecord::Pending(next.attempt_ref()))
        );
        peer.send(Frame::Result(Outcome::Granted {
            target_key: *fixture.peer.public().as_bytes(),
            machine_id: None,
        }))
        .await;
        next
    };
    let (answer, next) =
        guarded(async { tokio::join!(client.status(&target, receipt.start), server) }).await;
    assert_eq!(answer, PairingStatus::Unknown);
    assert!(!fixture.pinned());
    assert_eq!(
        fixture.record(),
        Some(PairingRecord::Pending(next.attempt_ref()))
    );
    drop(next);
}

fn saved_receipt(fixture: &Fixture) -> PairingReceipt {
    PairingReceipt {
        start: PairingStart {
            id: [13; 32],
            target: fixture.peer.public(),
            class: Class::App,
        },
        attempt: remote_pair::Attempt {
            window: binding(Class::App).window,
            transcript_hash: [14; 32],
        },
        matched_at: SystemTime::now(),
    }
}

#[tokio::test]
async fn d_role_status_admission_refuses_tombstone_lookup_failure_expiry_and_no_local_match() {
    for case in [
        "tombstone",
        "read_error",
        "expired",
        "unmatched",
        "other_key",
    ] {
        let fixture = Fixture::new();
        let client = fixture.client(None);
        let mut receipt = saved_receipt(&fixture);
        {
            let mut store = fixture.store.state.lock().unwrap();
            match case {
                "tombstone" => {
                    store.remove_for_good(fixture.peer.public());
                }
                "read_error" => store.tombstone_lookup_failed = true,
                "expired" => {
                    receipt.matched_at -= Duration::from_secs(remote_pair::RECEIPT_LIFETIME_S)
                }
                _ => {}
            }
            store.pairing.insert(
                receipt.start.target,
                if case == "unmatched" {
                    PairingRecord::Pending(receipt.start)
                } else {
                    PairingRecord::Matched(receipt)
                },
            );
        }
        let listener = listen().await;
        let mut target = fixture.target(Some(&listener));
        if case == "other_key" {
            target.key = DeviceKeypair::generate().unwrap().public();
        }
        assert_eq!(
            client.status(&target, receipt.start).await,
            PairingStatus::Unknown,
            "{case}"
        );
        assert!(timeout(ABSENCE, listener.accept()).await.is_err(), "{case}");
        assert!(!fixture.pinned(), "{case}");
    }
}

#[tokio::test]
async fn d_role_status_rejects_wrong_key_and_extra_frame_but_clears_non_grant() {
    for case in [
        "wrong_key",
        "extra_frame",
        "not_granted",
        "no_status_responder",
    ] {
        let fixture = Fixture::new();
        let client = fixture.client(None);
        let receipt = saved_receipt(&fixture);
        fixture
            .store
            .state
            .lock()
            .unwrap()
            .pairing
            .insert(receipt.start.target, PairingRecord::Matched(receipt));
        let listener = listen().await;
        let target = fixture.target(Some(&listener));
        let server = async {
            if case == "no_status_responder" {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_handshake_record::<96>(&mut stream).await.unwrap();
                return;
            }
            let mut peer = Target::direct(&listener, &fixture, Purpose::Status).await;
            assert_eq!(peer.read().await, Frame::Status(receipt.attempt));
            let key = *fixture.peer.public().as_bytes();
            match case {
                "wrong_key" => {
                    peer.send(Frame::Result(Outcome::Granted {
                        target_key: *fixture.leaf.public().as_bytes(),
                        machine_id: None,
                    }))
                    .await
                }
                "extra_frame" => {
                    peer.send(Frame::Result(Outcome::Granted {
                        target_key: key,
                        machine_id: None,
                    }))
                    .await;
                    peer.send(Frame::Bye(ByeCode::Failed)).await;
                }
                "not_granted" => peer.send(Frame::Result(Outcome::NotGranted)).await,
                _ => unreachable!(),
            }
        };
        let (result, ()) =
            guarded(async { tokio::join!(client.status(&target, receipt.start), server) }).await;
        let expected = if case == "not_granted" {
            PairingStatus::NotGranted
        } else {
            PairingStatus::Unknown
        };
        assert_eq!(result, expected, "{case}");
        assert_eq!(
            client
                .receipt(fixture.peer.public())
                .await
                .unwrap()
                .is_none(),
            case == "not_granted",
            "{case}"
        );
        assert!(!fixture.pinned(), "{case}");
    }
}

#[tokio::test]
async fn d_role_does_not_commit_before_binding_or_accept_early_or_wrong_key_grants() {
    for case in [
        "first_frame",
        "early_grant",
        "wrong_key",
        "non_grant",
        "bye",
        "confirmer_rotation",
        "removed_target",
    ] {
        let mut fixture = Fixture::new();
        let listener = listen().await;
        let client = fixture.client(None);
        let handle = client
            .start(fixture.target(Some(&listener)), Class::App)
            .await
            .unwrap();
        let mut peer = Target::direct(&listener, &fixture, Purpose::Pair).await;
        let valid_grant = Frame::Result(Outcome::Granted {
            target_key: *fixture.peer.public().as_bytes(),
            machine_id: None,
        });
        if case == "first_frame" {
            peer.expect_no_frame_yet().await;
            peer.send(valid_grant).await;
            peer.expect_closed().await;
            assert_eq!(terminal(&handle).await, denied(PairingFailure::Protocol));
            assert!(matches!(fixture.record(), Some(PairingRecord::Pending(_))));
            continue;
        }
        let inputs = peer.start_exchange(Class::App).await;
        let attempt = peer.finish_exchange(&fixture, Mode::Direct, inputs).await;
        if matches!(case, "early_grant" | "confirmer_rotation") {
            let (_, answer) = guarded(fixture.prompts.recv()).await.unwrap();
            if case == "early_grant" {
                peer.send(valid_grant).await;
            } else {
                peer.send(Frame::Result(Outcome::NotGranted)).await;
            }
            peer.expect_closed().await;
            assert!(answer.send(Decision::Confirm).is_err());
            let expected = if case == "early_grant" {
                PairingFailure::Protocol
            } else {
                PairingFailure::PeerRefused
            };
            assert_eq!(terminal(&handle).await, denied(expected));
            assert!(client
                .receipt(fixture.peer.public())
                .await
                .unwrap()
                .is_none());
        } else {
            fixture
                .answer(
                    remote_pair::code(&attempt.transcript_hash),
                    Decision::Confirm,
                )
                .await;
            assert_eq!(peer.read().await, Frame::Match(true));
            let (frame, reason) = match case {
                "wrong_key" => (
                    Frame::Result(Outcome::Granted {
                        target_key: *fixture.leaf.public().as_bytes(),
                        machine_id: None,
                    }),
                    PairingFailure::WrongTarget,
                ),
                "non_grant" => (
                    Frame::Result(Outcome::NotGranted),
                    PairingFailure::PeerRefused,
                ),
                "bye" => (Frame::Bye(ByeCode::Declined), PairingFailure::Declined),
                "removed_target" => {
                    fixture
                        .store
                        .state
                        .lock()
                        .unwrap()
                        .remove_for_good(fixture.peer.public());
                    (valid_grant, PairingFailure::NotAdmitted)
                }
                _ => unreachable!(),
            };
            peer.send(frame).await;
            // A grant the device can't accept after its match may still hide a grant
            // on the target, so the receipt stays for Check status.
            let expected = if case == "wrong_key" {
                PairingState::ResultNotReceived {
                    reason: Some(reason),
                }
            } else {
                denied(reason)
            };
            assert_eq!(terminal(&handle).await, expected);
            assert_eq!(
                client
                    .receipt(fixture.peer.public())
                    .await
                    .unwrap()
                    .is_none(),
                matches!(case, "bye" | "non_grant")
            );
        }
        assert!(!fixture.pinned(), "{case}");
    }
}

#[tokio::test]
async fn d_role_direct_authentication_drops_a_provisional_side_b_leg() {
    let mut fixture = Fixture::new();
    let listener = listen().await;
    let pipe = listen().await;
    let (control, _held) = relay_control_channel();
    let client = fixture.client(Some(control));
    let handle = client
        .start(fixture.target(Some(&listener)), Class::App)
        .await
        .unwrap();
    let route = client
        .route_relay(ticket(&pipe, fixture.peer.public()))
        .unwrap();
    let mut stream = guarded(accept_pipe(&pipe)).await;
    let noise = guarded(initiate_remote_pairing(
        &mut stream,
        Arc::new(fixture.peer.clone()),
        fixture.leaf.public(),
        Purpose::Pair,
        Mode::TargetRelay,
    ))
    .await
    .unwrap();
    let mut relayed = Target { stream, noise };
    relayed.send(Frame::Window(binding(Class::App))).await;
    relayed.expect_no_frame_yet().await;
    let mut direct = Target::direct(&listener, &fixture, Purpose::Pair).await;
    relayed.expect_closed().await;
    let inputs = direct.start_exchange(Class::App).await;
    let attempt = direct.finish_exchange(&fixture, Mode::Direct, inputs).await;
    fixture
        .answer(
            remote_pair::code(&attempt.transcript_hash),
            Decision::Confirm,
        )
        .await;
    assert_eq!(direct.read().await, Frame::Match(true));
    direct.send(Frame::Result(Outcome::NotGranted)).await;
    assert_eq!(terminal(&handle).await, denied(PairingFailure::PeerRefused));
    assert!(guarded(route).await.unwrap().unwrap());
    assert!(!fixture.pinned());
}

#[tokio::test]
async fn d_role_rejects_published_invalid_frames_before_any_disclosure() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../test-vectors/remote-pairing-v1/cases.json"
    ))
    .unwrap();
    for case in vectors["rejected"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let fixture = Fixture::new();
        let listener = listen().await;
        let client = fixture.client(None);
        let handle = client
            .start(fixture.target(Some(&listener)), Class::Phone)
            .await
            .unwrap();
        let mut peer = Target::direct(&listener, &fixture, Purpose::Pair).await;
        if name == "machine_id" {
            peer.send(Frame::Window(binding(Class::Phone))).await;
            assert!(matches!(peer.read().await, Frame::Commit(_)));
        }
        peer.send_bytes(&hex::decode(case["frame_hex"].as_str().unwrap()).unwrap())
            .await;
        if name == "truncated" {
            peer.stream.shutdown().await.unwrap();
        }
        peer.expect_closed().await;
        assert_eq!(
            terminal(&handle).await,
            denied(PairingFailure::Protocol),
            "{name}"
        );
        assert!(!fixture.pinned(), "{name}");
        if name == "machine_id" {
            assert!(matches!(fixture.record(), Some(PairingRecord::Claimed(_))));
        } else {
            assert!(
                matches!(fixture.record(), Some(PairingRecord::Pending(_))),
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn d_role_relay_honors_retry_after_and_backs_off() {
    use crate::control::TestPendingRelayGrants;
    use fed_core::rdv::Refusal;

    let mut fixture = Fixture::new();
    std::mem::swap(&mut fixture.leaf, &mut fixture.peer);
    let (control, mut requests) = relay_control_channel();
    let pairing = fixture.client(Some(control));
    let target = fixture.target(None);
    let _attempt = pairing.start(target, Class::App).await.unwrap();
    let mut open = guarded(requests.recv()).await.unwrap();
    tokio::time::pause();
    let mut pending = TestPendingRelayGrants::new();
    for (id, retry_after, earliest) in [(1_u64, Some(12_000_u64), 12_000), (2, None, 1_500)] {
        let seq = DecimalString::from(id);
        assert!(pending.insert(seq.clone(), open).is_ok());
        let refused = tokio::time::Instant::now();
        assert!(pending.refusal(&Refusal {
            server_seq: seq.clone(),
            of_seq: seq,
            of_type: "relay_open".into(),
            code: "rate_limited".into(),
            message: "slow down".into(),
            retry_after_ms: retry_after.map(DecimalString::from),
        }));
        open = guarded(requests.recv()).await.unwrap();
        assert!(
            refused.elapsed() >= Duration::from_millis(earliest),
            "relay_open retried after {:?}",
            refused.elapsed()
        );
    }
}

#[tokio::test]
async fn d_role_lower_key_relay_uses_mode_01_for_ceremony_and_status() {
    for status in [false, true] {
        let mut fixture = Fixture::new();
        std::mem::swap(&mut fixture.leaf, &mut fixture.peer);
        let (control, mut requests) = relay_control_channel();
        let pairing = fixture.client(Some(control));
        let target = fixture.target(None);
        let pipe = listen().await;
        let mut cloud = CloudScript::new().await;
        cloud.identity = fixture.leaf.clone();
        cloud.peer = fixture.peer.clone();
        cloud.config.relay_base_url = format!("ws://{}", pipe.local_addr().unwrap());
        cloud.config.allow_insecure_relay = true;
        let mirror = RegistryMirror::new(Arc::clone(&fixture.store));
        let stop = CancellationToken::new();
        let control_finished = tokio::sync::Notify::new();
        let control_client = cloud.client(&mirror, &stop);
        let receipt = saved_receipt(&fixture);
        if status {
            fixture
                .store
                .state
                .lock()
                .unwrap()
                .pairing
                .insert(receipt.start.target, PairingRecord::Matched(receipt));
        }
        let (ack, ready) = oneshot::channel();
        let server = async {
            let mut ws = cloud.accept_hello().await;
            send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
            ack.send(()).unwrap();
            let open = ws.next().await.unwrap().unwrap();
            let ClientMessage::RelayOpen(open) =
                serde_json::from_str(open.to_text().unwrap()).unwrap()
            else {
                panic!("expected relay_open")
            };
            assert_eq!(open.to, target.key.to_hex());
            let mut grant = ticket(&pipe, target.key).grant().clone();
            grant.side = PipeSide::A;
            grant.of_seq = Some(open.seq.to_string());
            grant.server_seq = DecimalString::from(2_u64);
            send_server(&mut ws, ServerMessage::RelayGrant(grant)).await;
            control_finished.notified().await;
        };
        let mut prompts = std::mem::replace(&mut fixture.prompts, mpsc::unbounded_channel().1);
        let peer_side = async {
            let carrier = guarded(accept_pipe(&pipe)).await;
            let purpose = if status {
                Purpose::Status
            } else {
                Purpose::Pair
            };
            let mut peer = Target::respond(
                carrier,
                &fixture.peer,
                fixture.leaf.public(),
                purpose,
                Mode::DeviceRelay,
            )
            .await;
            if status {
                assert_eq!(peer.read().await, Frame::Status(receipt.attempt));
            } else {
                let inputs = peer.start_exchange(Class::App).await;
                let attempt = peer
                    .finish_exchange(&fixture, Mode::DeviceRelay, inputs)
                    .await;
                let (shown, confirm) = guarded(prompts.recv()).await.unwrap();
                assert_eq!(shown.code, remote_pair::code(&attempt.transcript_hash));
                confirm.send(Decision::Confirm).unwrap();
                assert_eq!(peer.read().await, Frame::Match(true));
            }
            peer.send(Frame::Result(Outcome::Granted {
                target_key: *target.key.as_bytes(),
                machine_id: None,
            }))
            .await;
            peer.stream.shutdown().await.unwrap();
        };
        let device = async {
            ready.await.unwrap();
            if status {
                assert_eq!(
                    pairing.status(&target, receipt.start).await,
                    PairingStatus::Granted
                );
            } else {
                let attempt = pairing.start(target.clone(), Class::App).await.unwrap();
                assert_eq!(terminal(&attempt).await, PairingState::Granted);
            }
            assert!(fixture.pinned());
            stop.cancel();
        };
        let control_task = async {
            let result = control_client.run_once(&mut requests, None).await;
            control_finished.notify_one();
            result
        };
        let (control_result, (), (), ()) =
            guarded(async { tokio::join!(control_task, server, peer_side, device) }).await;
        assert!(control_result.is_ok(), "{control_result:?}");
    }
}

#[tokio::test]
async fn d_role_cancelled_ceremony_redeems_no_delayed_outbound_grant() {
    let mut fixture = Fixture::new();
    std::mem::swap(&mut fixture.leaf, &mut fixture.peer);
    let pipe = listen().await;
    let (control, mut requests) = relay_control_channel();
    let pairing = fixture.client(Some(control));
    let mut cloud = CloudScript::new().await;
    cloud.identity = fixture.leaf.clone();
    cloud.peer = fixture.peer.clone();
    cloud.config.relay_base_url = format!("ws://{}", pipe.local_addr().unwrap());
    cloud.config.allow_insecure_relay = true;
    let mirror = RegistryMirror::new(Arc::clone(&fixture.store));
    let stop = CancellationToken::new();
    let control_finished = tokio::sync::Notify::new();
    let control_client = cloud.client(&mirror, &stop);
    let server = async {
        let mut ws = cloud.accept_hello().await;
        send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
        let attempt = pairing
            .start(fixture.target(None), Class::App)
            .await
            .unwrap();
        let open = ws.next().await.unwrap().unwrap();
        let ClientMessage::RelayOpen(open) = serde_json::from_str(open.to_text().unwrap()).unwrap()
        else {
            panic!("expected relay_open")
        };
        attempt.cancel();
        assert_eq!(terminal(&attempt).await, PairingState::Cancelled);
        let mut grant = ticket(&pipe, fixture.peer.public()).grant().clone();
        grant.side = PipeSide::A;
        grant.of_seq = Some(open.seq.to_string());
        grant.server_seq = DecimalString::from(2_u64);
        send_server(&mut ws, ServerMessage::RelayGrant(grant)).await;
        assert!(timeout(ABSENCE, pipe.accept()).await.is_err());
        stop.cancel();
        control_finished.notified().await;
    };
    let control_task = async {
        let result = control_client.run_once(&mut requests, None).await;
        control_finished.notify_one();
        result
    };
    let (control_result, ()) = guarded(async { tokio::join!(control_task, server) }).await;
    assert!(control_result.is_ok(), "{control_result:?}");
    assert!(!fixture.pinned());
}

/// After the device recorded its match, a pin that could not be written and
/// a cancel by the caller both leave the receipt in place: the target may
/// have granted, so the single flow reports the result as not received and
/// the app can offer Check status.
#[tokio::test]
async fn d_role_failed_pin_or_cancel_after_match_is_result_not_received() {
    for case in ["pin_write_failed", "cancelled"] {
        let mut fixture = Fixture::new();
        let listener = listen().await;
        let client = fixture.client(None);
        let handle = client
            .start(fixture.target(Some(&listener)), Class::App)
            .await
            .unwrap();
        let mut peer = Target::direct(&listener, &fixture, Purpose::Pair).await;
        let inputs = peer.start_exchange(Class::App).await;
        let attempt = peer.finish_exchange(&fixture, Mode::Direct, inputs).await;
        fixture
            .answer(
                remote_pair::code(&attempt.transcript_hash),
                Decision::Confirm,
            )
            .await;
        assert_eq!(peer.read().await, Frame::Match(true));
        let reason = if case == "pin_write_failed" {
            fixture
                .store
                .fail_next_pair_commit
                .store(true, std::sync::atomic::Ordering::SeqCst);
            peer.send(Frame::Result(Outcome::Granted {
                target_key: *fixture.peer.public().as_bytes(),
                machine_id: None,
            }))
            .await;
            Some(PairingFailure::Store)
        } else {
            handle.cancel();
            None
        };
        assert_eq!(
            terminal(&handle).await,
            PairingState::ResultNotReceived { reason },
            "{case}"
        );
        assert!(!fixture.pinned(), "{case}");
        let receipt = client.receipt(fixture.peer.public()).await.unwrap();
        assert!(
            receipt.is_some_and(
                |receipt| receipt.attempt == attempt && receipt.start == handle.attempt_ref()
            ),
            "{case}"
        );
    }
}
