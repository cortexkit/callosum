use super::*;

use cortexkit_fed_client::control::{RegistryUpdate, RegistryUpdateView};
use cortexkit_fed_client::remote_pairing::{
    BatchAlert, BatchChannel, BatchChannelError, BatchConsentTarget, BatchDecision, BatchEnd,
    BatchHandle, BatchHooks, BatchProgress, BatchTargetState, BatchWatch,
};
use fed_core::{
    rdv::{
        Candidate, CandidateKind, CandidateProvenance, LocalTombstoneRecord, RegistryChange,
        RegistryRow, FED_SERVE_CAPABILITY,
    },
    remote_pair_batch::{
        self as wire, BatchOutcome, BatchState, DeviceTarget, ExcludedTarget, ExclusionReason,
        LocalAppOpenReply, LowerHex, OfferAcceptParams, OfferReportParams, OfferWatchParams,
        OfferWatchReply, TargetCode, TargetState, Verdict, VerdictResult,
    },
};

const ACCOUNT: &str = "batch-test-account";

type Accept = (OfferAcceptParams, oneshot::Sender<()>);
type Consent = (Vec<BatchConsentTarget>, oneshot::Sender<BatchDecision>);

struct Channel {
    notices: Mutex<Option<mpsc::UnboundedReceiver<Result<OfferWatchReply, BatchChannelError>>>>,
    accept: mpsc::UnboundedSender<Accept>,
    reports: mpsc::UnboundedSender<OfferReportParams>,
    store: Arc<MemoryStore>,
}

#[async_trait]
impl BatchChannel for Channel {
    async fn watch(&self, params: OfferWatchParams) -> Result<BatchWatch, BatchChannelError> {
        assert_eq!(params.capability, Some(capability()));
        let notices = self.notices.lock().unwrap().take().expect("only one watch");
        Ok(Box::pin(futures_util::stream::unfold(
            notices,
            |mut notices| async { notices.recv().await.map(|item| (item, notices)) },
        )))
    }

    async fn accept(&self, params: OfferAcceptParams) -> Result<(), BatchChannelError> {
        assert_eq!(params.capability, Some(capability()));
        // Check the durable records inside the accept call, before it opens any target.
        for key in &params.targets {
            let key = PublicKey::try_from_bytes(key.0).unwrap();
            assert!(matches!(self.store.state.lock().unwrap().pairing.get(&key),
                Some(PairingRecord::Pending(start)) if start.target == key));
        }
        let (ack, receive) = oneshot::channel();
        self.accept.send((params, ack)).unwrap();
        receive.await.map_err(|_| BatchChannelError::Closed)
    }

    async fn report(&self, params: OfferReportParams) -> Result<(), BatchChannelError> {
        assert_eq!(params.capability, Some(capability()));
        let key = PublicKey::try_from_bytes(params.target_key.0).unwrap();
        assert!(matches!(self.store.state.lock().unwrap().pairing.get(&key),
            Some(PairingRecord::Consumed(claim)) if claim.binding.window.id == params.window_id.0));
        self.reports.send(params).unwrap();
        Ok(())
    }
}

struct Card {
    prompt: mpsc::UnboundedSender<Consent>,
    alerts: mpsc::UnboundedSender<(BatchConsentTarget, BatchAlert)>,
}

#[async_trait]
impl BatchHooks for Card {
    async fn accept(&self, targets: Vec<BatchConsentTarget>) -> BatchDecision {
        let (decision, reply) = oneshot::channel();
        self.prompt.send((targets, decision)).unwrap();
        reply.await.unwrap()
    }

    fn alert(&self, target: &BatchConsentTarget, kind: BatchAlert) {
        self.alerts.send((target.clone(), kind)).unwrap();
    }
}

struct Script {
    handle: BatchHandle,
    notices: mpsc::UnboundedSender<Result<OfferWatchReply, BatchChannelError>>,
    offer: OfferWatchReply,
    accepts: mpsc::UnboundedReceiver<Accept>,
    reports: mpsc::UnboundedReceiver<OfferReportParams>,
    prompts: mpsc::UnboundedReceiver<Consent>,
    alerts: mpsc::UnboundedReceiver<(BatchConsentTarget, BatchAlert)>,
    confirmer: PublicKey,
}

fn fingerprint(key: PublicKey) -> wire::Fingerprint {
    LowerHex(hex::decode(key.fingerprint()).unwrap().try_into().unwrap())
}

fn wire_key(key: PublicKey) -> wire::Key {
    LowerHex(*key.as_bytes())
}

fn capability() -> wire::Capability {
    wire::Capability(LowerHex([0x42; 32]))
}

fn keypair() -> DeviceKeypair {
    DeviceKeypair::generate().unwrap()
}

fn seed(fixture: &Fixture, key: PublicKey, direct: Option<&TcpListener>, relay: bool) {
    let candidate = |kind, addr| Candidate {
        kind,
        addr,
        provenance: CandidateProvenance::SelfReported,
        generation: DecimalString::from(1u64),
        observed_at_ms: DecimalString::from(1u64),
        expires_at_ms: DecimalString::from(u64::MAX),
    };
    let candidates = if let Some(listener) = direct {
        vec![candidate(
            CandidateKind::Lan,
            Some(listener.local_addr().unwrap().to_string()),
        )]
    } else if relay {
        vec![candidate(CandidateKind::Relay, None)]
    } else {
        vec![]
    };
    fixture.store.state.lock().unwrap().registry.insert(
        (ACCOUNT.into(), key),
        RegistryRow {
            x25519_pubkey_hex: key.to_hex(),
            ed25519_pubkey_hex: "00".repeat(32),
            name: format!("D's {}", &key.fingerprint()[..8]),
            platform: "windows".into(),
            capabilities: vec![FED_SERVE_CAPABILITY.into()],
            candidates,
            last_seen_ms: DecimalString::from(1u64),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: "enrolled".into(),
            supersession_generation: None,
        },
    );
}

impl Script {
    fn new(fixture: &Fixture, client: &RemotePairing<MemoryStore>, keys: &[PublicKey]) -> Self {
        let confirmer = keypair().public();
        let offer = OfferWatchReply {
            batch_id: LowerHex([0x42; 16]),
            device: wire::Device {
                fingerprint: fingerprint(fixture.leaf.public()),
                name: "D".into(),
                class: wire::Class::App,
            },
            state: BatchState::Offered,
            outcome: None,
            targets: keys
                .iter()
                .map(|&key| DeviceTarget {
                    fingerprint: fingerprint(key),
                    name: "name supplied by C, never display".into(),
                    target_key: wire_key(key),
                    state: TargetState::Waiting,
                    code: None,
                    window_id: None,
                    generation: None,
                    verdict: None,
                })
                .collect(),
        };
        let reply = LocalAppOpenReply {
            batch_id: offer.batch_id,
            device: offer.device.clone(),
            targets: offer
                .targets
                .iter()
                .map(|target| wire::OfferedTarget {
                    target_key: target.target_key,
                    name: target.name.clone(),
                    short_fp: LowerHex([0; 4]),
                })
                .collect(),
            request_id: LowerHex([0xc3; 16]),
            capability: capability(),
            confirmer_key: wire_key(confirmer),
        };
        let (notices, receive) = mpsc::unbounded_channel();
        let (accept, accepts) = mpsc::unbounded_channel();
        let (reports, reports_in) = mpsc::unbounded_channel();
        let (prompt, prompts) = mpsc::unbounded_channel();
        let (alert, alerts) = mpsc::unbounded_channel();
        let channel = Arc::new(Channel {
            notices: Mutex::new(Some(receive)),
            accept,
            reports,
            store: fixture.store.clone(),
        });
        let handle = client
            .run_local_batch(
                channel,
                reply,
                ACCOUNT.into(),
                Arc::new(Card {
                    prompt,
                    alerts: alert,
                }),
            )
            .unwrap();
        Self {
            handle,
            notices,
            offer,
            accepts,
            reports: reports_in,
            prompts,
            alerts,
            confirmer,
        }
    }

    fn publish(&self, state: OfferWatchReply) {
        self.notices.send(Ok(state)).unwrap();
    }

    async fn choose(&mut self, decision: BatchDecision) -> (Vec<BatchConsentTarget>, Accept) {
        self.publish(self.offer.clone());
        let (card, consent) = guarded(self.prompts.recv()).await.unwrap();
        consent.send(decision).unwrap();
        (card, guarded(self.accepts.recv()).await.unwrap())
    }

    fn binding(&self, index: usize) -> Binding {
        let mut bind = binding(Class::App);
        bind.confirmer_key = *self.confirmer.as_bytes();
        bind.window.id = [index as u8; 16];
        bind
    }

    fn pairing(&self) -> OfferWatchReply {
        OfferWatchReply {
            state: BatchState::Pairing,
            ..self.offer.clone()
        }
    }
}

fn opened(target: &mut DeviceTarget, binding: &Binding) {
    target.state = TargetState::Opened;
    target.window_id = Some(LowerHex(binding.window.id));
    target.generation = Some(wire::Generation(binding.window.generation));
}

fn matched(target: &mut DeviceTarget, report: &OfferReportParams) {
    target.state = TargetState::Matched;
    target.verdict = Some(Verdict {
        result: VerdictResult::Matched,
        window_id: report.window_id,
        generation: report.generation,
        transcript_hash: report.transcript_hash,
    });
}

fn finish(mut notice: OfferWatchReply, outcome: BatchOutcome) -> OfferWatchReply {
    notice.state = BatchState::Ended;
    notice.outcome = Some(outcome);
    notice
}

async fn done(handle: &BatchHandle) -> BatchProgress {
    let mut states = handle.states();
    let state = guarded(states.wait_for(|progress| progress.end.is_some()))
        .await
        .unwrap()
        .clone();
    state
}

async fn exchange(
    fixture: &Fixture,
    listener: &TcpListener,
    key: &DeviceKeypair,
    binding: &Binding,
) -> (Target<TcpStream>, remote_pair::Attempt) {
    let (stream, _) = guarded(listener.accept()).await.unwrap();
    let device = fixture.leaf.public();
    let mut target = Target::respond(stream, key, device, Purpose::Pair, Mode::Direct).await;
    target.send(Frame::Window(binding.clone())).await;
    let Frame::Commit(commit) = target.read().await else {
        panic!("expected commit");
    };
    let nonce_r = [0x24; 32];
    target.send(Frame::Nonce(nonce_r)).await;
    let Frame::Reveal(nonce_i) = target.read().await else {
        panic!("expected reveal");
    };
    let handshake_hash = target.noise.handshake_hash();
    let target_key = key.public();
    let exchange = Exchange {
        binding,
        device_key: device.as_bytes(),
        target_key: target_key.as_bytes(),
        mode: Mode::Direct,
        handshake_hash: &handshake_hash,
    };
    let attempt = remote_pair::Attempt {
        window: binding.window,
        transcript_hash: exchange.transcript_hash(&commit, &nonce_r, &nonce_i),
    };
    (target, attempt)
}

fn assert_report(
    report: &OfferReportParams,
    batch: wire::BatchId,
    key: PublicKey,
    attempt: remote_pair::Attempt,
) {
    assert_eq!(report.batch_id, batch);
    assert_eq!(report.target_key, wire_key(key));
    assert_eq!(report.window_id.0, attempt.window.id);
    assert_eq!(report.generation.0, attempt.window.generation);
    assert_eq!(report.transcript_hash.0, attempt.transcript_hash);
}

async fn grant<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Target<S>, key: PublicKey) {
    peer.send(Frame::Result(Outcome::Granted {
        target_key: *key.as_bytes(),
        machine_id: Some(TARGET_MACHINE_ID),
    }))
    .await;
}

macro_rules! vector {
    ($name:literal) => {
        include_str!(concat!(
            "../../../../../test-vectors/remote-pairing-batch-v1/",
            $name,
            ".json"
        ))
    };
}

// Replay the published watch's states using the test peers' keys. The live
// exchange must supply the digest; a synthetic digest cannot authorize it.
fn sample(script: &Script, source: &str) -> OfferWatchReply {
    let value: serde_json::Value = serde_json::from_str(source).unwrap();
    let mut watch: OfferWatchReply = serde_json::from_value(value["d_watch"].clone()).unwrap();
    watch.device = script.offer.device.clone();
    assert_eq!(watch.targets.len(), script.offer.targets.len());
    for (wire, real) in watch.targets.iter_mut().zip(&script.offer.targets) {
        wire.target_key = real.target_key;
    }
    watch
}

fn bind_sample(target: &DeviceTarget, mut binding: Binding) -> Binding {
    binding.window.id = target.window_id.unwrap().0;
    binding.window.generation = target.generation.unwrap().0;
    binding
}

#[tokio::test]
async fn batch_registry_intersection_alerts_and_uses_local_names() {
    let fixture = Fixture::new();
    let known = fixture.peer.public();
    let missing = keypair().public();
    seed(&fixture, known, None, false);
    let mut script = Script::new(&fixture, &fixture.client(None), &[known, missing]);
    script.offer = sample(&script, vector!("registry-01-offered"));
    let (card, (accept, ack)) = script.choose(BatchDecision::AcceptAll).await;
    assert_eq!(
        card[0].name,
        Some(format!("D's {}", &known.fingerprint()[..8]))
    );
    assert_eq!(card[1].name, None);
    assert_eq!(card[1].short_fingerprint, missing.fingerprint()[..8]);
    assert_eq!(
        guarded(script.alerts.recv()).await.unwrap(),
        (card[1].clone(), BatchAlert::KeyDisagrees)
    );
    assert_eq!(accept.targets, [wire_key(known)]);
    assert_eq!(
        accept.excluded,
        [ExcludedTarget {
            target_key: wire_key(missing),
            reason: ExclusionReason::KeyDisagrees
        }]
    );
    assert!(!fixture
        .store
        .state
        .lock()
        .unwrap()
        .pairing
        .contains_key(&missing));
    ack.send(()).unwrap();
    let mut excluded = sample(&script, vector!("registry-02-excluded"));
    script.publish(excluded.clone());
    excluded.targets[0].state = TargetState::Skipped;
    excluded.targets[0].code = Some(TargetCode::NotAllowed);
    script.publish(finish(excluded, BatchOutcome::Completed));
    let result = done(&script.handle).await;
    assert_eq!(
        result.targets[0].state,
        BatchTargetState::Skipped(TargetCode::NotAllowed)
    );
    assert_eq!(result.targets[1].state, BatchTargetState::KeyDisagrees);
    assert!(script.reports.try_recv().is_err());
}

#[tokio::test]
async fn batch_key_disagrees_shows_only_safe_name_claims_with_local_fingerprint() {
    let fixture = Fixture::new();
    let known = fixture.peer.public();
    let keys = [
        known,
        keypair().public(),
        keypair().public(),
        keypair().public(),
    ];
    seed(&fixture, known, None, false);
    let mut script = Script::new(&fixture, &fixture.client(None), &keys);
    let names = [
        "Desk according to confirmer",
        "Café Lab",
        "Hidden\u{202e} text",
        "Room \"Blue\"",
    ];
    for (target, name) in script.offer.targets.iter_mut().zip(names) {
        target.name = name.into();
        target.fingerprint = LowerHex([0xff; 16]);
    }
    script.publish(script.offer.clone());
    let (card, consent) = guarded(script.prompts.recv()).await.unwrap();
    assert_eq!(
        card[0].name,
        Some(format!("D's {}", &known.fingerprint()[..8]))
    );
    assert_eq!(card[0].offered_name, None);
    for (target, (key, claim)) in
        card[1..]
            .iter()
            .zip(keys[1..].iter().zip([Some(names[1]), None, None]))
    {
        assert_eq!(target.name, None);
        assert_eq!(target.offered_name.as_deref(), claim);
        assert_eq!(target.short_fingerprint, key.fingerprint()[..8]);
        assert_eq!(
            guarded(script.alerts.recv()).await.unwrap(),
            (target.clone(), BatchAlert::KeyDisagrees)
        );
    }

    // The registry row disappeared after the card was shown but before the person confirmed.
    fixture
        .store
        .state
        .lock()
        .unwrap()
        .registry
        .remove(&(ACCOUNT.into(), known))
        .unwrap();
    consent.send(BatchDecision::AcceptAll).unwrap();
    let (accept, ack) = guarded(script.accepts.recv()).await.unwrap();
    assert!(accept.targets.is_empty());
    assert!(accept
        .excluded
        .iter()
        .all(|target| target.reason == ExclusionReason::KeyDisagrees));
    let (alert, kind) = guarded(script.alerts.recv()).await.unwrap();
    assert_eq!(kind, BatchAlert::KeyDisagrees);
    assert_eq!(alert.name, None);
    assert_eq!(alert.offered_name.as_deref(), Some(names[0]));
    assert_eq!(alert.short_fingerprint, known.fingerprint()[..8]);
    ack.send(()).unwrap();
    let mut notice = script.pairing();
    for target in &mut notice.targets {
        target.state = TargetState::KeyDisagrees;
    }
    script.publish(finish(notice, BatchOutcome::Declined));
    assert_eq!(done(&script.handle).await.targets[0].computer, alert);
}

#[tokio::test]
async fn batch_excludes_pin_and_allocation_race_receipt_without_deleting_it() {
    let fixture = Fixture::new();
    let with_receipt = fixture.peer.public();
    let pinned = keypair().public();
    seed(&fixture, with_receipt, None, false);
    seed(&fixture, pinned, None, false);
    fixture.store.state.lock().unwrap().pins.insert(pinned);
    let client = fixture.client(None);
    let mut script = Script::new(&fixture, &client, &[pinned, with_receipt]);
    script.publish(sample(&script, vector!("already-paired-01-offered")));
    let (card, decision) = guarded(script.prompts.recv()).await.unwrap();
    assert_eq!(card[0].excluded, Some(ExclusionReason::AlreadyPaired));
    assert_eq!(card[1].excluded, None);
    let receipt = saved_receipt(&fixture);
    fixture
        .store
        .state
        .lock()
        .unwrap()
        .pairing
        .insert(with_receipt, PairingRecord::Matched(receipt));
    decision.send(BatchDecision::AcceptAll).unwrap();
    let (accept, ack) = guarded(script.accepts.recv()).await.unwrap();
    assert!(accept.targets.is_empty());
    assert_eq!(
        accept.excluded,
        [pinned, with_receipt].map(|key| ExcludedTarget {
            target_key: wire_key(key),
            reason: ExclusionReason::AlreadyPaired,
        })
    );
    ack.send(()).unwrap();
    let mut notice = sample(&script, vector!("already-paired-02-excluded"));
    notice.outcome = Some(BatchOutcome::Declined);
    script.publish(notice);
    let state = done(&script.handle).await;
    assert_eq!(state.end, Some(BatchEnd::Finished(BatchOutcome::Declined)));
    assert!(state
        .targets
        .iter()
        .all(|target| target.state == BatchTargetState::AlreadyPaired
            && target.attempt_ref.is_none()));
    assert_eq!(client.receipt(with_receipt).await.unwrap(), Some(receipt));
    assert!(fixture.store.is_pinned(pinned).unwrap());
    assert!(!fixture.pinned());
}

#[tokio::test]
async fn batch_not_now_and_unticking_send_declined_without_overriding_security_exclusions() {
    for select_first in [false, true] {
        let fixture = Fixture::new();
        let first = fixture.peer.public();
        let second = keypair().public();
        let missing = keypair().public();
        seed(&fixture, first, None, false);
        seed(&fixture, second, None, false);
        let mut script = Script::new(&fixture, &fixture.client(None), &[first, second, missing]);
        script.publish(script.offer.clone());
        let (card, decision) = guarded(script.prompts.recv()).await.unwrap();
        assert_eq!(
            guarded(script.alerts.recv()).await.unwrap(),
            (card[2].clone(), BatchAlert::KeyDisagrees)
        );
        decision
            .send(if select_first {
                BatchDecision::Selected(vec![wire_key(first)])
            } else {
                BatchDecision::Decline
            })
            .unwrap();
        let (accept, ack) = guarded(script.accepts.recv()).await.unwrap();
        assert_eq!(
            accept.targets,
            if select_first {
                vec![wire_key(first)]
            } else {
                vec![]
            }
        );
        assert_eq!(
            accept.excluded.last().unwrap().reason,
            ExclusionReason::KeyDisagrees
        );
        for exclusion in &accept.excluded[..accept.excluded.len() - 1] {
            assert_eq!(exclusion.reason, ExclusionReason::Declined);
        }
        assert_eq!(
            fixture.store.state.lock().unwrap().pairing.len(),
            usize::from(select_first)
        );
        ack.send(()).unwrap();
        let mut end = script.pairing();
        end.targets[0].state = if select_first {
            TargetState::Skipped
        } else {
            TargetState::Declined
        };
        end.targets[0].code = select_first.then_some(TargetCode::NotAllowed);
        end.targets[1].state = TargetState::Declined;
        end.targets[2].state = TargetState::KeyDisagrees;
        script.publish(finish(
            end,
            if select_first {
                BatchOutcome::Completed
            } else {
                BatchOutcome::Declined
            },
        ));
        let result = done(&script.handle).await;
        assert_eq!(result.targets[1].state, BatchTargetState::Declined);
        assert_eq!(result.targets[2].state, BatchTargetState::KeyDisagrees);
        assert!(script.alerts.try_recv().is_err());
    }
}

#[tokio::test]
async fn batch_verdict_checks_window_generation_hash_and_batch_before_durable_match() {
    let fixture = Fixture::new();
    let peer = fixture.peer.public();
    let listener = listen().await;
    seed(&fixture, peer, Some(&listener), false);
    let mut script = Script::new(&fixture, &fixture.client(None), &[peer]);
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    ack.send(()).unwrap();
    let mut notice = sample(&script, vector!("wrong-session-01-opened"));
    let binding = bind_sample(&notice.targets[0], script.binding(0));
    script.publish(notice.clone());
    let (mut target, attempt) = exchange(&fixture, &listener, &fixture.peer, &binding).await;
    let report = guarded(script.reports.recv()).await.unwrap();
    assert_report(&report, notice.batch_id, peer, attempt);
    for unchanged in [
        vector!("wrong-session-02-ignored"),
        vector!("wrong-session-03-stale"),
    ] {
        script.publish(sample(&script, unchanged));
        target.expect_no_frame_yet().await;
    }
    for variant in ["window", "generation", "hash", "batch"] {
        let mut wrong = notice.clone();
        matched(&mut wrong.targets[0], &report);
        let child = &mut wrong.targets[0];
        let verdict = child.verdict.as_mut().unwrap();
        match variant {
            "window" => {
                verdict.window_id.0[0] ^= 1;
                child.window_id = Some(verdict.window_id);
            }
            "generation" => {
                verdict.generation = wire::Generation(NonZeroU64::MIN);
                child.generation = Some(verdict.generation);
            }
            "hash" => verdict.transcript_hash.0[0] ^= 1,
            "batch" => wrong.batch_id.0[0] ^= 1,
            _ => unreachable!(),
        }
        script.publish(wrong);
        target.expect_no_frame_yet().await;
        assert!(
            matches!(fixture.record(), Some(PairingRecord::Consumed(_))),
            "{variant}"
        );
        assert!(!fixture.pinned());
    }
    notice = sample(&script, vector!("wrong-session-04-matched"));
    matched(&mut notice.targets[0], &report);
    script.publish(notice.clone());
    assert_eq!(target.read().await, Frame::Match(true));
    assert!(
        matches!(fixture.record(), Some(PairingRecord::Matched(receipt)) if receipt.attempt == attempt)
    );
    assert!(!fixture.pinned());
    grant(&mut target, peer).await;
    notice.targets[0].state = TargetState::Granted;
    script.publish(finish(notice, BatchOutcome::Completed));
    assert_eq!(
        done(&script.handle).await.targets[0].state,
        BatchTargetState::Granted
    );
    assert_eq!(
        fixture.engine.peer_machine_id(peer).await.unwrap(),
        Some(TARGET_MACHINE_ID)
    );
    assert!(script.reports.try_recv().is_err());
    assert!(fixture.prompts.is_empty());
}

#[tokio::test]
async fn batch_early_right_key_grant_cannot_pin_or_leave_a_receipt() {
    let fixture = Fixture::new();
    let listener = listen().await;
    let key = fixture.peer.public();
    seed(&fixture, key, Some(&listener), false);
    let client = fixture.client(None);
    let mut script = Script::new(&fixture, &client, &[key]);
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    ack.send(()).unwrap();
    let notice = sample(&script, vector!("early-grant-01-opened"));
    let binding = bind_sample(&notice.targets[0], script.binding(0));
    script.publish(notice);
    let (mut target, _) = exchange(&fixture, &listener, &fixture.peer, &binding).await;
    let report = guarded(script.reports.recv()).await.unwrap();
    let mut ignored = sample(&script, vector!("early-grant-02-ignored"));
    script.publish(ignored.clone());
    grant(&mut target, key).await;
    target.expect_closed().await;
    matched(&mut ignored.targets[0], &report);
    ignored.targets[0].state = TargetState::Granted;
    script.publish(finish(ignored, BatchOutcome::Completed));
    let result = done(&script.handle).await;
    assert_eq!(
        result.targets[0].state,
        BatchTargetState::NotGranted(PairingFailure::Protocol)
    );
    assert_eq!(result.targets[0].confirmer_state, TargetState::Granted);
    assert!(client.receipt(key).await.unwrap().is_none());
    assert!(!fixture.pinned());
}

#[tokio::test]
async fn batch_lost_grant_keeps_receipt_even_if_confirmer_observed_grant() {
    lost_result(vector!("lost-grant"), TargetState::Granted).await;
    lost_result(vector!("result-unknown"), TargetState::ResultUnknown).await;
}

async fn lost_result(source: &str, observed: TargetState) {
    let fixture = Fixture::new();
    let listener = listen().await;
    let key = fixture.peer.public();
    seed(&fixture, key, Some(&listener), false);
    let client = fixture.client(None);
    let mut script = Script::new(&fixture, &client, &[key]);
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    ack.send(()).unwrap();
    let mut lost = sample(&script, source);
    let binding = bind_sample(&lost.targets[0], script.binding(0));
    let mut notice = script.pairing();
    opened(&mut notice.targets[0], &binding);
    script.publish(notice.clone());
    let (mut target, attempt) = exchange(&fixture, &listener, &fixture.peer, &binding).await;
    let report = guarded(script.reports.recv()).await.unwrap();
    matched(&mut notice.targets[0], &report);
    script.publish(notice);
    assert_eq!(target.read().await, Frame::Match(true));
    drop(target);
    lost.targets[0].verdict.as_mut().unwrap().transcript_hash = report.transcript_hash;
    script.publish(lost);
    let result = done(&script.handle).await;
    assert_eq!(result.targets[0].state, BatchTargetState::ResultNotReceived);
    assert_eq!(result.targets[0].confirmer_state, observed);
    let receipt = client.receipt(key).await.unwrap().unwrap();
    assert_eq!(receipt.attempt, attempt);
    assert_eq!(Some(receipt.start), result.targets[0].attempt_ref);
    assert!(!fixture.pinned());
    assert_eq!(fixture.engine.peer_machine_id(key).await.unwrap(), None);
    assert!(timeout(ABSENCE, listener.accept()).await.is_err());
    assert!(script.reports.try_recv().is_err());
}

/// After the device recorded its match and sent it, a result it can't accept
/// (here a grant naming another key) may still hide a grant on the target.
/// The receipt is kept for Check status, so the child is "result not
/// received", not a plain failure.
#[tokio::test]
async fn batch_unusable_result_after_match_keeps_receipt_as_result_not_received() {
    let fixture = Fixture::new();
    let listener = listen().await;
    let key = fixture.peer.public();
    seed(&fixture, key, Some(&listener), false);
    let client = fixture.client(None);
    let mut script = Script::new(&fixture, &client, &[key]);
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    ack.send(()).unwrap();
    let source = sample(&script, vector!("lost-grant"));
    let binding = bind_sample(&source.targets[0], script.binding(0));
    let mut notice = script.pairing();
    opened(&mut notice.targets[0], &binding);
    script.publish(notice.clone());
    let (mut target, attempt) = exchange(&fixture, &listener, &fixture.peer, &binding).await;
    let report = guarded(script.reports.recv()).await.unwrap();
    matched(&mut notice.targets[0], &report);
    script.publish(notice.clone());
    assert_eq!(target.read().await, Frame::Match(true));
    grant(&mut target, keypair().public()).await;
    notice.targets[0].state = TargetState::Granted;
    script.publish(finish(notice, BatchOutcome::Completed));
    let result = done(&script.handle).await;
    assert_eq!(result.targets[0].state, BatchTargetState::ResultNotReceived);
    let receipt = client.receipt(key).await.unwrap().unwrap();
    assert_eq!(receipt.attempt, attempt);
    assert_eq!(Some(receipt.start), result.targets[0].attempt_ref);
    assert!(!fixture.pinned());
}

#[tokio::test]
async fn batch_not_granted_sample_keeps_confirmer_refusal_separate_from_local_failure() {
    let fixture = Fixture::new();
    let listener = listen().await;
    let key = fixture.peer.public();
    seed(&fixture, key, Some(&listener), false);
    let client = fixture.client(None);
    let mut script = Script::new(&fixture, &client, &[key]);
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    ack.send(()).unwrap();
    let denied = sample(&script, vector!("not-granted"));
    let binding = bind_sample(&denied.targets[0], script.binding(0));
    let mut notice = script.pairing();
    opened(&mut notice.targets[0], &binding);
    script.publish(notice);
    let (mut target, _) = exchange(&fixture, &listener, &fixture.peer, &binding).await;
    guarded(script.reports.recv()).await.unwrap();
    target.send(Frame::Result(Outcome::NotGranted)).await;
    script.publish(denied);
    let result = done(&script.handle).await;
    assert_eq!(
        result.targets[0].state,
        BatchTargetState::NotGranted(PairingFailure::PeerRefused)
    );
    assert_eq!(result.targets[0].confirmer_code, Some(TargetCode::Failed));
    assert!(client.receipt(key).await.unwrap().is_none());
    assert!(!fixture.pinned());
}

#[tokio::test]
async fn batch_relay_only_lower_key_is_ready_even_before_accept_ack() {
    let fixture = Fixture::new();
    let t = fixture.peer.public();
    let d = fixture.leaf.public();
    assert!(t < d);
    let (control, _held) = relay_control_channel();
    let client = fixture.client(Some(control));
    seed(&fixture, t, None, true);
    let mut script = Script::new(&fixture, &client, &[t]);
    script.offer = sample(&script, vector!("relay-01-offered"));
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    assert!(matches!(fixture.record(), Some(PairingRecord::Pending(_))));
    script.publish(sample(&script, vector!("relay-02-ready")));

    let pipe = listen().await;
    let route = client.route_relay(ticket(&pipe, t)).unwrap();
    let mut stream = guarded(accept_pipe(&pipe)).await;
    let noise = guarded(initiate_remote_pairing(
        &mut stream,
        Arc::new(fixture.peer.clone()),
        d,
        Purpose::Pair,
        Mode::TargetRelay,
    ))
    .await
    .unwrap();
    let mut target = Target { stream, noise };
    let notice = sample(&script, vector!("relay-03-opened"));
    let binding = bind_sample(&notice.targets[0], script.binding(0));
    script.publish(notice);
    target.send(Frame::Window(binding.clone())).await;
    let nonce_i = [0x42; 32];
    let hash = target.noise.handshake_hash();
    let exchange = Exchange {
        binding: &binding,
        device_key: d.as_bytes(),
        target_key: t.as_bytes(),
        mode: Mode::TargetRelay,
        handshake_hash: &hash,
    };
    let commit = exchange.commitment(&nonce_i);
    target.send(Frame::Commit(commit)).await;
    ack.send(()).unwrap();
    let Frame::Nonce(nonce_r) = target.read().await else {
        panic!("expected relay responder nonce")
    };
    target.send(Frame::Reveal(nonce_i)).await;
    let report = guarded(script.reports.recv()).await.unwrap();
    let attempt = remote_pair::Attempt {
        window: binding.window,
        transcript_hash: exchange.transcript_hash(&commit, &nonce_r, &nonce_i),
    };
    assert_report(&report, script.offer.batch_id, t, attempt);
    let mut verdict = sample(&script, vector!("relay-04-matched"));
    verdict.targets[0].verdict.as_mut().unwrap().transcript_hash = report.transcript_hash;
    script.publish(verdict);
    assert_eq!(target.read().await, Frame::Match(true));
    assert_eq!(client.receipt(t).await.unwrap().unwrap().attempt, attempt);
    grant(&mut target, t).await;
    let mut ended = sample(&script, vector!("relay-05-granted"));
    ended.targets[0].verdict.as_mut().unwrap().transcript_hash = report.transcript_hash;
    script.publish(ended);
    assert_eq!(
        done(&script.handle).await.targets[0].state,
        BatchTargetState::Granted
    );
    assert!(guarded(route).await.unwrap().unwrap());
    assert!(fixture.pinned());
}

async fn parallel(count: usize, mismatch_sample: bool) {
    let fixture = Fixture::new();
    let keys = (0..count).map(|_| keypair()).collect::<Vec<_>>();
    let public = keys.iter().map(DeviceKeypair::public).collect::<Vec<_>>();
    let mut listeners = Vec::new();
    for &key in &public {
        let listener = listen().await;
        seed(&fixture, key, Some(&listener), false);
        listeners.push(listener);
    }
    let client = fixture.client(None);
    let mut script = Script::new(&fixture, &client, &public);
    let (_, (accept, ack)) = script.choose(BatchDecision::AcceptAll).await;
    assert_eq!(accept.targets.len(), count);
    assert!(accept.excluded.is_empty());
    ack.send(()).unwrap();

    let mut notice = if mismatch_sample {
        sample(&script, vector!("mismatch-01-opened"))
    } else {
        script.pairing()
    };
    let opened_count = if mismatch_sample { count - 1 } else { count };
    let bindings = (0..opened_count)
        .map(|i| {
            let binding = script.binding(i);
            if mismatch_sample {
                bind_sample(&notice.targets[i], binding)
            } else {
                binding
            }
        })
        .collect::<Vec<_>>();
    for (child, binding) in notice.targets.iter_mut().zip(&bindings) {
        opened(child, binding);
    }
    script.publish(notice.clone());

    let mut peers = Vec::new();
    for ((key, listener), binding) in keys.iter().zip(&listeners).zip(&bindings) {
        peers.push(exchange(&fixture, listener, key, binding).await);
    }
    let mut reports = HashMap::new();
    // Nothing is authorized to match until all live children have reported.
    for _ in 0..opened_count {
        let report = guarded(script.reports.recv()).await.unwrap();
        assert!(reports.insert(report.target_key, report).is_none());
    }
    for i in 0..opened_count {
        let report = &reports[&wire_key(public[i])];
        assert_report(report, script.offer.batch_id, public[i], peers[i].1);
    }

    if mismatch_sample {
        let mut isolated = sample(&script, vector!("mismatch-02-isolated"));
        isolated.targets[1]
            .verdict
            .as_mut()
            .unwrap()
            .transcript_hash = reports[&wire_key(public[1])].transcript_hash;
        script.publish(isolated);
        assert_eq!(
            guarded(script.alerts.recv()).await.unwrap().1,
            BatchAlert::Mismatch
        );
        peers[0].0.expect_closed().await;
        notice = sample(&script, vector!("mismatch-03-completed"));
    }
    let first = usize::from(mismatch_sample);
    for i in first..opened_count {
        matched(&mut notice.targets[i], &reports[&wire_key(public[i])]);
    }
    notice.state = BatchState::Pairing;
    notice.outcome = None;
    script.publish(notice.clone());
    for i in first..opened_count {
        assert_eq!(peers[i].0.read().await, Frame::Match(true));
        assert_eq!(
            client.receipt(public[i]).await.unwrap().unwrap().attempt,
            peers[i].1
        );
    }
    for i in first..opened_count {
        grant(&mut peers[i].0, public[i]).await;
        notice.targets[i].state = TargetState::Granted;
    }
    script.publish(finish(notice, BatchOutcome::Completed));
    let result = done(&script.handle).await;
    for (target, key) in result
        .targets
        .iter()
        .zip(&public)
        .take(opened_count)
        .skip(first)
    {
        assert_eq!(target.state, BatchTargetState::Granted);
        assert!(fixture.store.is_pinned(*key).unwrap());
        assert_eq!(
            fixture.engine.peer_machine_id(*key).await.unwrap(),
            Some(TARGET_MACHINE_ID)
        );
    }
    if mismatch_sample {
        assert_eq!(result.targets[0].state, BatchTargetState::Mismatch);
        assert_eq!(
            result.targets[count - 1].state,
            BatchTargetState::Skipped(TargetCode::NotAllowed)
        );
        for i in [0, count - 1] {
            assert!(!fixture.store.is_pinned(public[i]).unwrap());
            assert!(client.receipt(public[i]).await.unwrap().is_none());
        }
    }
    assert!(script.reports.try_recv().is_err());
    assert!(script.alerts.try_recv().is_err());
}

#[tokio::test]
async fn batch_mismatch_isolated_while_other_targets_pin() {
    parallel(4, true).await;
}

#[tokio::test]
async fn batch_sixteen_parallel_targets_keep_independent_receipts_and_pins() {
    parallel(16, false).await;
}

#[tokio::test]
async fn batch_channel_loss_stops_unconfirmed_child_but_does_not_roll_back_other_grant() {
    let fixture = Fixture::new();
    let keys = [fixture.peer.clone(), keypair()];
    let public = keys.each_ref().map(DeviceKeypair::public);
    let listeners = [listen().await, listen().await];
    for i in 0..2 {
        seed(&fixture, public[i], Some(&listeners[i]), false);
    }
    let client = fixture.client(None);
    let mut script = Script::new(&fixture, &client, &public);
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    ack.send(()).unwrap();
    let mut notice = sample(&script, vector!("channel-loss-01-pairing"));
    let bindings = [0, 1].map(|i| bind_sample(&notice.targets[i], script.binding(i)));
    for (target, binding) in notice.targets.iter_mut().zip(&bindings) {
        opened(target, binding);
        target.verdict = None;
    }
    script.publish(notice.clone());
    let (mut confirmed, _) = exchange(&fixture, &listeners[0], &keys[0], &bindings[0]).await;
    let (mut unconfirmed, _) = exchange(&fixture, &listeners[1], &keys[1], &bindings[1]).await;
    let mut reports = HashMap::new();
    for _ in 0..2 {
        let report = guarded(script.reports.recv()).await.unwrap();
        reports.insert(report.target_key, report);
    }
    matched(&mut notice.targets[0], &reports[&wire_key(public[0])]);
    script.publish(notice);
    assert_eq!(confirmed.read().await, Frame::Match(true));
    unconfirmed.expect_no_frame_yet().await;
    drop(script.notices);
    unconfirmed.expect_closed().await;
    grant(&mut confirmed, public[0]).await;
    let result = done(&script.handle).await;
    assert_eq!(
        result.end,
        Some(BatchEnd::Channel(BatchChannelError::Closed))
    );
    assert_eq!(result.targets[0].state, BatchTargetState::Granted);
    assert_eq!(result.targets[1].state, BatchTargetState::Expired);
    assert!(fixture.pinned());
    assert!(!fixture.store.is_pinned(public[1]).unwrap());
    assert!(client.receipt(public[1]).await.unwrap().is_none());
}

#[tokio::test]
async fn batch_window_must_name_confirmer_from_the_authenticated_local_reply() {
    let fixture = Fixture::new();
    let listener = listen().await;
    let peer = fixture.peer.public();
    seed(&fixture, peer, Some(&listener), false);
    let mut script = Script::new(&fixture, &fixture.client(None), &[peer]);
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    ack.send(()).unwrap();
    let mut target = Target::direct(&listener, &fixture, Purpose::Pair).await;
    let mut binding = script.binding(0);
    binding.confirmer_key[0] ^= 1;
    target.send(Frame::Window(binding)).await;
    target.expect_closed().await;
    let mut notice = script.pairing();
    opened(&mut notice.targets[0], &script.binding(0));
    notice.targets[0].state = TargetState::NotGranted;
    notice.targets[0].code = Some(TargetCode::Failed);
    script.publish(finish(notice, BatchOutcome::Completed));
    assert_eq!(
        done(&script.handle).await.targets[0].state,
        BatchTargetState::NotGranted(PairingFailure::NotAdmitted)
    );
    assert!(script.reports.try_recv().is_err());
    assert!(!fixture.pinned());
}

async fn exchange_before_watch_open(
    fixture: &Fixture,
) -> (Script, Target<TcpStream>, Binding, remote_pair::Attempt) {
    let listener = listen().await;
    let key = fixture.peer.public();
    seed(fixture, key, Some(&listener), false);
    let mut script = Script::new(fixture, &fixture.client(None), &[key]);
    let (_, (_, ack)) = script.choose(BatchDecision::AcceptAll).await;
    ack.send(()).unwrap();
    script.publish(script.pairing());
    let binding = script.binding(0);
    let (target, attempt) = exchange(fixture, &listener, &fixture.peer, &binding).await;

    // The target read the device's nonce reveal and the device consumed the
    // pending pairing start. The confirmer's watch still lists the target as waiting.
    assert!(
        matches!(fixture.record(), Some(PairingRecord::Consumed(claim)) if claim.binding == binding)
    );
    assert!(
        timeout(ABSENCE, script.reports.recv()).await.is_err(),
        "reported before opened"
    );
    assert_eq!(
        script.handle.states().borrow().targets[0].confirmer_state,
        TargetState::Waiting
    );
    (script, target, binding, attempt)
}

#[tokio::test]
async fn batch_report_waits_for_opened_with_matching_window_and_generation() {
    let fixture = Fixture::new();
    let key = fixture.peer.public();
    let (mut script, mut target, binding, attempt) = exchange_before_watch_open(&fixture).await;
    let mut notice = script.pairing();
    opened(&mut notice.targets[0], &script.binding(1));
    script.publish(notice.clone());
    assert!(
        timeout(ABSENCE, script.reports.recv()).await.is_err(),
        "reported for the wrong window"
    );

    opened(&mut notice.targets[0], &binding);
    notice.targets[0].generation = Some(wire::Generation(NonZeroU64::MIN));
    script.publish(notice.clone());
    assert!(
        timeout(ABSENCE, script.reports.recv()).await.is_err(),
        "reported for the wrong generation"
    );

    opened(&mut notice.targets[0], &binding);
    script.publish(notice.clone());
    let report = guarded(script.reports.recv()).await.unwrap();
    assert_report(&report, notice.batch_id, key, attempt);
    matched(&mut notice.targets[0], &report);
    script.publish(notice.clone());
    assert_eq!(target.read().await, Frame::Match(true));
    grant(&mut target, key).await;
    notice.targets[0].state = TargetState::Granted;
    script.publish(finish(notice, BatchOutcome::Completed));
    assert_eq!(
        done(&script.handle).await.targets[0].state,
        BatchTargetState::Granted
    );
    assert!(script.reports.try_recv().is_err());
}

#[tokio::test]
async fn batch_report_never_sent_if_window_expires_before_first_opened_notice() {
    let fixture = Fixture::new();
    let (mut script, mut target, binding, _) = exchange_before_watch_open(&fixture).await;
    let mut notice = script.pairing();
    let observed = &mut notice.targets[0];
    observed.state = TargetState::Expired;
    observed.code = Some(TargetCode::Expired);
    observed.window_id = Some(LowerHex(binding.window.id));
    observed.generation = Some(wire::Generation(binding.window.generation));
    script.publish(finish(notice, BatchOutcome::Completed));
    assert_eq!(
        done(&script.handle).await.targets[0].state,
        BatchTargetState::Expired
    );
    assert!(script.reports.try_recv().is_err());
    target.expect_closed().await;
    assert!(matches!(fixture.record(), Some(PairingRecord::Consumed(_))));
    assert!(!fixture.pinned());
}

#[tokio::test]
async fn batch_cancel_or_shutdown_after_match_reports_result_not_received() {
    for stop_engine in [false, true] {
        let fixture = Fixture::new();
        let (mut script, mut target, binding, attempt) = exchange_before_watch_open(&fixture).await;
        let mut notice = script.pairing();
        opened(&mut notice.targets[0], &binding);
        script.publish(notice.clone());
        let report = guarded(script.reports.recv()).await.unwrap();
        matched(&mut notice.targets[0], &report);
        script.publish(notice);
        assert_eq!(target.read().await, Frame::Match(true));

        if stop_engine {
            guarded(fixture.engine.shutdown()).await;
        } else {
            script.handle.cancel();
        }
        let end = done(&script.handle).await;
        assert_eq!(end.end, Some(BatchEnd::Cancelled));
        assert_eq!(end.targets[0].state, BatchTargetState::ResultNotReceived);
        let Some(PairingRecord::Matched(receipt)) = fixture.record() else {
            panic!("a match that reached the target must remain recoverable");
        };
        assert_eq!(receipt.attempt, attempt);
        assert_eq!(end.targets[0].attempt_ref, Some(receipt.start));
        assert!(!fixture.pinned());
        target.expect_closed().await;
    }
}

#[tokio::test]
async fn batch_final_notice_timeout_releases_reservation_and_preserves_receipt() {
    let fixture = Fixture::new();
    let receipt = saved_receipt(&fixture);
    let pending = receipt.start.target;
    let eligible = keypair().public();
    for key in [pending, eligible] {
        seed(&fixture, key, None, false);
    }
    fixture
        .store
        .state
        .lock()
        .unwrap()
        .pairing
        .insert(pending, PairingRecord::Matched(receipt));
    let client = fixture.client(None);
    let mut script = Script::new(&fixture, &client, &[pending, eligible]);
    let (_, (accept, ack)) = script.choose(BatchDecision::Decline).await;
    assert!(accept.targets.is_empty());

    // The confirmer acknowledges the empty accept but leaves its watch open.
    tokio::time::pause();
    ack.send(()).unwrap();
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert!(script.handle.states().borrow().end.is_none());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let end = done(&script.handle).await;
    tokio::time::resume();
    assert_eq!(end.end, Some(BatchEnd::FinalStateUnknown));
    assert_eq!(end.targets[0].state, BatchTargetState::AlreadyPaired);
    assert_eq!(end.targets[1].state, BatchTargetState::Declined);
    assert_eq!(client.receipt(pending).await.unwrap(), Some(receipt));
    assert!(!fixture.store.is_pinned(eligible).unwrap());
    assert!(script.reports.try_recv().is_err());

    let next = client
        .start(
            PairingTarget {
                key: eligible,
                ..fixture.target(None)
            },
            Class::App,
        )
        .await
        .unwrap();
    next.cancel();
    assert_eq!(terminal(&next).await, PairingState::Cancelled);
}

#[tokio::test]
async fn batch_early_frame_before_match_write_discards_only_its_receipt() {
    for incomplete in [false, true] {
        let fixture = Fixture::new();
        let key = fixture.peer.public();
        let mut unrelated = saved_receipt(&fixture);
        unrelated.start.target = keypair().public();
        fixture
            .store
            .state
            .lock()
            .unwrap()
            .pairing
            .insert(unrelated.start.target, PairingRecord::Matched(unrelated));

        let (mut script, mut target, binding, attempt) = exchange_before_watch_open(&fixture).await;
        let mut notice = script.pairing();
        opened(&mut notice.targets[0], &binding);
        script.publish(notice.clone());
        let report = guarded(script.reports.recv()).await.unwrap();
        let (persisted, resume) = MemoryStore::pause_commit(&fixture.store.next_pair_match_pause);
        matched(&mut notice.targets[0], &report);
        script.publish(notice.clone());
        guarded(persisted).await.unwrap();
        assert!(
            matches!(fixture.record(), Some(PairingRecord::Matched(receipt)) if receipt.attempt == attempt)
        );

        // The receipt is durable, but the device has not tried to write its match.
        let grant = Frame::Result(Outcome::Granted {
            target_key: *key.as_bytes(),
            machine_id: Some(TARGET_MACHINE_ID),
        })
        .encode();
        let len = if incomplete {
            grant.len() - 1
        } else {
            grant.len()
        };
        target.stream.set_nodelay(true).unwrap();
        target.send_bytes(&grant[..len]).await;
        target.expect_no_frame_yet().await;
        resume.send(()).unwrap();
        target.expect_closed().await;
        notice.targets[0].state = TargetState::NotGranted;
        notice.targets[0].code = Some(TargetCode::Failed);
        script.publish(finish(notice, BatchOutcome::Completed));
        assert_eq!(
            done(&script.handle).await.targets[0].state,
            BatchTargetState::NotGranted(PairingFailure::Protocol)
        );

        let client = fixture.client(None);
        assert!(
            client.receipt(key).await.unwrap().is_none(),
            "kept a receipt for a match that could not have reached the target"
        );
        assert_eq!(
            client.receipt(unrelated.start.target).await.unwrap(),
            Some(unrelated)
        );
        assert!(!fixture.pinned());
    }
}

#[tokio::test]
async fn batch_reserves_only_its_route_before_spawn_and_drop_releases_it() {
    let fixture = Fixture::new();
    let client = fixture.client(None);
    let (session, mut computer) = paired_idle_session(&fixture).await;
    let (other_session, mut other_computer) = paired_idle_session(&fixture).await;
    let (prompt, _) = mpsc::unbounded_channel();
    let (alerts, _) = mpsc::unbounded_channel();
    let hooks = Arc::new(Card { prompt, alerts });
    let run = |session| client.run_batch(session, ACCOUNT.into(), Class::Phone, hooks.clone());

    let first = run(session.clone()).unwrap();
    // Neither run has polled the watch yet on this current-thread test runtime.
    assert!(matches!(run(session.clone()), Err(PairingStartError::Busy)));
    let other = run(other_session).unwrap();
    assert!(matches!(
        computer.next_frame().await.header,
        FedHeader::Subscribe { id: 1, .. }
    ));
    assert!(matches!(
        other_computer.next_frame().await.header,
        FedHeader::Subscribe { id: 1, .. }
    ));
    computer
        .send(serde_json::json!({"type":"open","id":1}), b"")
        .await;

    let mut states = first.states();
    drop(first);
    let ended = guarded(states.wait_for(|state| state.end.is_some()))
        .await
        .unwrap();
    assert_eq!(ended.end, Some(BatchEnd::Cancelled));
    assert!(matches!(
        computer.next_frame().await.header,
        FedHeader::Unsubscribe { id: 1 }
    ));
    computer
        .send(
            serde_json::json!({"type":"end","id":1,"reason":"unsubscribed"}),
            b"",
        )
        .await;

    let replacement = run(session).unwrap();
    assert!(matches!(
        computer.next_frame().await.header,
        FedHeader::Subscribe { id: 2, .. }
    ));
    drop((replacement, other));
    guarded(fixture.engine.shutdown()).await;
}

async fn paired_idle_session(fixture: &Fixture) -> (OriginSession, LeafPeer) {
    let (local, remote) =
        leaf_transport_with_keys(Arc::new(fixture.leaf.clone()), Arc::new(keypair())).await;
    let mut hello = serving_hello();
    hello.max_subscriptions = 2;
    let (install, mut computer) =
        LeafPeer::connect_transport(&fixture.engine, local, remote, hello).await;
    computer.empty_catalog().await;
    (guarded(install).await.unwrap().unwrap(), computer)
}

#[tokio::test]
async fn batch_paired_route_uses_live_watch_and_durable_mutations_without_capability() {
    let fixture = Fixture::new();
    let t = fixture.peer.public();
    let c = keypair();
    let listener = listen().await;
    seed(&fixture, t, Some(&listener), false);
    let (local, remote) =
        leaf_transport_with_keys(Arc::new(fixture.leaf.clone()), Arc::new(c.clone())).await;
    let (open, mut computer) =
        LeafPeer::connect_transport(&fixture.engine, local, remote, serving_hello()).await;
    computer.empty_catalog().await;
    let session = guarded(open).await.unwrap().unwrap();
    computer
        .send(
            serde_json::json!({"type":"catalog","generation":1}),
            br#"{
        "modules":[{"module_id":"callosum","module_version":"1","concurrency":"serial","tools":[],
        "management":{"operations":[
            {"name":"callosum.remote_pairing_offer_watch","kind":"query","delivery":"watch"},
            {"name":"callosum.remote_pairing_offer_accept","kind":"mutate"},
            {"name":"callosum.remote_pairing_offer_report","kind":"mutate"}
        ]}}]}"#,
        )
        .await;
    let catalog = guarded(session.wait_for_catalog_change(None))
        .await
        .unwrap();
    assert_eq!(catalog.modules[0].operations.len(), 3);
    let (prompt, mut prompts) = mpsc::unbounded_channel();
    let (alerts, _) = mpsc::unbounded_channel();
    let client = fixture.client(None);
    let handle = client
        .run_batch(
            session,
            ACCOUNT.into(),
            Class::Phone,
            Arc::new(Card { prompt, alerts }),
        )
        .unwrap();
    let FedFrame {
        header: FedHeader::Subscribe { id, module, op },
        body,
    } = computer.next_frame().await
    else {
        panic!("expected a single subscription on the pinned session");
    };
    assert_eq!(module, "callosum");
    assert_eq!(op, "callosum.remote_pairing_offer_watch");
    assert_eq!(body, b"{}");
    computer
        .send(serde_json::json!({"type":"open","id":id}), b"")
        .await;
    let case: serde_json::Value = serde_json::from_str(vector!("relay-01-offered")).unwrap();
    let mut watch: OfferWatchReply = serde_json::from_value(case["d_watch"].clone()).unwrap();
    watch.device.fingerprint = fingerprint(fixture.leaf.public());
    watch.targets[0].target_key = wire_key(t);
    let send = |watch: &OfferWatchReply| serde_json::to_vec(watch).unwrap();
    let notice = serde_json::json!({"type":"notice","id":id});
    computer.send(notice.clone(), &send(&watch)).await;
    let (_, consent) = guarded(prompts.recv()).await.unwrap();
    consent.send(BatchDecision::AcceptAll).unwrap();
    let accept = acknowledge_mutation(&mut computer, "callosum.remote_pairing_offer_accept").await;
    assert_eq!(accept["targets"], serde_json::json!([wire_key(t)]));
    assert!(matches!(fixture.record(), Some(PairingRecord::Pending(_))));

    let mut binding = binding(Class::Phone);
    binding.confirmer_key = *c.public().as_bytes();
    watch.state = BatchState::Pairing;
    opened(&mut watch.targets[0], &binding);
    computer.send(notice.clone(), &send(&watch)).await;
    let (mut target, attempt) = exchange(&fixture, &listener, &fixture.peer, &binding).await;
    // A phone in a batch proves itself through the same hook.
    assert_eq!(
        target.read_phone_attestation().await,
        Frame::Attestation(Attestation::new([7; 32], vec![1, 2, 3]).unwrap())
    );
    let report: OfferReportParams = serde_json::from_value(
        acknowledge_mutation(&mut computer, "callosum.remote_pairing_offer_report").await,
    )
    .unwrap();
    assert_report(&report, watch.batch_id, t, attempt);
    matched(&mut watch.targets[0], &report);
    computer.send(notice.clone(), &send(&watch)).await;
    assert_eq!(target.read().await, Frame::Match(true));
    grant(&mut target, t).await;
    watch.targets[0].state = TargetState::Granted;
    computer
        .send(notice, &send(&finish(watch, BatchOutcome::Completed)))
        .await;
    assert_eq!(
        done(&handle).await.targets[0].state,
        BatchTargetState::Granted
    );
}

async fn acknowledge_mutation(computer: &mut LeafPeer, method: &str) -> serde_json::Value {
    let frame = loop {
        let frame = computer.next_frame().await;
        if !matches!(frame.header, FedHeader::Keepalive { .. }) {
            break frame;
        }
    };
    let FedFrame {
        header:
            FedHeader::Call {
                effect,
                mutating: Some(true),
                ..
            },
        body,
    } = frame
    else {
        panic!(
            "expected catalog-classified mutation {method}, got {:?}",
            frame.header
        );
    };
    let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(request["method"], method);
    assert!(request["params"].get("capability").is_none());
    computer
        .handle
        .send(OutboundFrame {
            header_json: call_frame_header(
                &effect.incarnation,
                effect.seq,
                "response",
                false,
                true,
                false,
            ),
            body: b"{}".to_vec(),
        })
        .await
        .unwrap();
    request["params"].clone()
}

/// A row of the computer's new enrollment lifts its removal, but the computer
/// has forgotten its paired devices, so the batch must offer it again.
#[tokio::test]
async fn batch_offers_a_computer_that_was_removed_and_joined_again() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let target = fixture.peer.public();
    seed(&fixture, target, None, true);
    let first = store.state.lock().unwrap().registry[&(ACCOUNT.into(), target)].clone();
    let mirror = RegistryMirror::new(Arc::clone(store));
    let apply = async |update| {
        guarded(mirror.apply(
            ACCOUNT.into(),
            fixture.leaf.public(),
            RegistryUpdate::verified(update),
        ))
        .await
        .unwrap();
    };
    let added = |row| RegistryUpdateView::Delta {
        server_seq: 1,
        change: RegistryChange::Added,
        row,
    };

    let receipt = saved_receipt(&fixture);
    let effect = EffectRef {
        incarnation: ORIGIN_INCARNATION.into(),
        seq: 1,
    };
    {
        let mut state = store.state.lock().unwrap();
        state.pins.insert(target);
        state.machine_ids.insert(target, TARGET_MACHINE_ID);
        state
            .pairing
            .insert(target, PairingRecord::Matched(receipt));
    }
    let peer = PeerEpoch {
        fingerprint: target.fingerprint(),
        incarnation: PEER_INCARNATION.into(),
        ledger_epoch: EPOCH.into(),
    };
    store
        .record_intent(&peer, &effect, "remote", "run")
        .unwrap();

    apply(RegistryUpdateView::Tombstone(LocalTombstoneRecord {
        x25519_pubkey_hex: target.to_hex(),
        enrollment_id: "enrolled".into(),
        generation: 1_u64.into(),
        supersession_generation: Some(2_u64.into()),
        issued_at_ms: 1_u64.into(),
    }))
    .await;
    assert!(store.is_tombstoned(target).unwrap());
    apply(added(RegistryRow {
        reenrolled_after_tombstone: true,
        enrollment_id: "enrolled-again".into(),
        supersession_generation: Some(3_u64.into()),
        ..first
    }))
    .await;
    assert!(!store.is_tombstoned(target).unwrap());

    let mut script = Script::new(&fixture, &fixture.client(None), &[target]);
    let (card, (accept, ack)) = script.choose(BatchDecision::AcceptAll).await;
    assert_eq!(card[0].excluded, None, "the removed pairing still counted");
    assert_eq!(accept.targets, [wire_key(target)]);
    ack.send(()).unwrap();
    assert_eq!(store.state.lock().unwrap().machine_ids.get(&target), None);
    // A change that was open when the computer was removed may have run.
    assert!(matches!(
        store.effect(&effect).unwrap().unwrap().state,
        SendLogState::Unsettled
    ));
    fixture.engine.shutdown().await;
}

#[tokio::test]
async fn batch_pairs_again_after_a_receipt_has_expired() {
    let fixture = Fixture::new();
    let target = fixture.peer.public();
    seed(&fixture, target, None, false);
    let mut receipt = saved_receipt(&fixture);
    receipt.matched_at -= Duration::from_secs(remote_pair::RECEIPT_LIFETIME_S);
    fixture
        .store
        .state
        .lock()
        .unwrap()
        .pairing
        .insert(target, PairingRecord::Matched(receipt));

    let mut script = Script::new(&fixture, &fixture.client(None), &[target]);
    let (card, (accept, ack)) = script.choose(BatchDecision::AcceptAll).await;
    assert_eq!(card[0].excluded, None);
    assert_eq!(accept.targets, [wire_key(target)]);
    assert_ne!(fixture.record(), Some(PairingRecord::Matched(receipt)));
    ack.send(()).unwrap();
    fixture.engine.shutdown().await;
}
