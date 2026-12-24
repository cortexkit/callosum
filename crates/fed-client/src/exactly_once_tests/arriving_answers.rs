//! Waiting for an answer while long frames arrive. The computer is played by
//! hand, record by record, on a paused clock.

use super::*;
use std::collections::VecDeque;
use tokio::time::{sleep, Instant};

const PATIENCE_MS: u64 = 5_000;
pub(super) const PATIENCE: Duration = Duration::from_millis(PATIENCE_MS);
/// The clock stands still this long after the last byte of a long frame, and
/// this long while a record is missing.
const AFTER_LAST_BYTE: Duration = Duration::from_secs(1);
const RECORD_GAP: Duration = Duration::from_secs(5);

pub(super) type Change = JoinHandle<Result<(Terminal, MutationVerdict), OriginCallError>>;
pub(super) type Opening = JoinHandle<Result<OriginSession, LeafSessionError>>;

pub(super) fn secs(count: u64) -> Duration {
    Duration::from_secs(count)
}

/// The keys of one phone and one computer, for several connections.
pub(super) struct Keys {
    phone: Arc<DeviceKeypair>,
    computer: Arc<DeviceKeypair>,
}

impl Keys {
    pub(super) fn new() -> Self {
        Self {
            phone: Arc::new(DeviceKeypair::generate().unwrap()),
            computer: Arc::new(DeviceKeypair::generate().unwrap()),
        }
    }
}

pub(super) struct SlowComputer {
    stream: DuplexStream,
    noise: NoiseSession,
    assembler: FrameAssembler,
    frames: VecDeque<FedFrame>,
    /// The settled prefixes that the phone has confirmed, with a keepalive or
    /// with a change.
    pub(super) confirmed: Vec<EffectRef>,
}

impl SlowComputer {
    pub(super) async fn connect(client: &Arc<Client>, keys: &Keys) -> (Opening, Self) {
        Self::connect_as(client, keys, serving_hello(), 1 << 20).await
    }

    /// Connect with this hello of the computer. The phone can write `room`
    /// bytes ahead of what the computer reads.
    pub(super) async fn connect_as(
        client: &Arc<Client>,
        keys: &Keys,
        hello: HelloParams,
        room: usize,
    ) -> (Opening, Self) {
        let ((local, leaf_noise), (mut stream, mut noise)) =
            leaf_transport_with_room(keys.phone.clone(), keys.computer.clone(), room).await;
        let computer = keys.computer.public();
        client
            .store_call(move |store| store.pin_peer(computer))
            .await
            .unwrap();
        let opening = tokio::spawn({
            let client = Arc::clone(client);
            async move {
                client
                    .open_leaf_session(local, leaf_noise, "leaf".into())
                    .await
            }
        });
        exchange_hello(&mut stream, &mut noise, &hello)
            .await
            .unwrap();
        let computer = Self {
            stream,
            noise,
            assembler: FrameAssembler::new(1 << 20),
            frames: VecDeque::new(),
            confirmed: Vec::new(),
        };
        (opening, computer)
    }

    /// Connect and make the catalog known. Nothing waits for recovery.
    pub(super) async fn ready(client: &Arc<Client>, keys: &Keys) -> (OriginSession, Self) {
        let (opening, mut computer) = Self::connect(client, keys).await;
        let session = computer.opened(opening, 1).await;
        (session, computer)
    }

    /// Wait for the end of the installation and make the catalog known.
    pub(super) async fn opened(&mut self, opening: Opening, catalogs: u64) -> OriginSession {
        let session = opening.await.unwrap().unwrap();
        self.send(&catalog_header(catalogs), &catalog(0)).await;
        session.wait_for_catalog_change(None).await.unwrap();
        session
    }

    /// Drop the connection without a goodbye.
    pub(super) fn hang_up(&mut self) {
        self.stream = tokio::io::duplex(1).0;
    }

    pub(super) async fn send(&mut self, header: &[u8], body: &[u8]) {
        self.send_slowly(header, body, [Duration::ZERO]).await;
    }

    /// Send a frame in as many records as there are pauses, each after its
    /// pause.
    async fn send_slowly(&mut self, header: &[u8], body: &[u8], pauses: impl AsRef<[Duration]>) {
        let wire = encode_frame(header, body).unwrap();
        self.send_parts(&wire, pauses.as_ref(), pauses.as_ref().len())
            .await;
    }

    /// Send only the first `sent` of the parts that the frame has.
    async fn send_parts(&mut self, wire: &[u8], pauses: &[Duration], sent: usize) {
        let part = wire.len().div_ceil(pauses.len());
        for (bytes, pause) in wire.chunks(part).zip(pauses).take(sent) {
            sleep(*pause).await;
            self.noise.send_all(&mut self.stream, bytes).await.unwrap();
        }
    }

    /// The next frame that isn't about the connection itself.
    pub(super) async fn next(&mut self) -> FedHeader {
        self.next_frame().await.header
    }

    pub(super) async fn next_frame(&mut self) -> FedFrame {
        loop {
            if let Some(frame) = self.take_frame() {
                return frame;
            }
            timeout(GUARD, self.read_record())
                .await
                .expect("the phone sends a frame");
        }
    }

    /// Like [`Self::next_frame`], but only from what was read already.
    pub(super) fn take_frame(&mut self) -> Option<FedFrame> {
        while let Some(frame) = self.frames.pop_front() {
            match frame.header {
                FedHeader::Catalog { .. } => {}
                FedHeader::Keepalive {
                    confirmed_watermark,
                    ..
                } => self.confirmed.extend(confirmed_watermark),
                FedHeader::Call {
                    ref confirmed_watermark,
                    ..
                } => {
                    self.confirmed.extend(confirmed_watermark.clone());
                    return Some(frame);
                }
                _ => return Some(frame),
            }
        }
        None
    }

    pub(super) fn has_frame(&self) -> bool {
        !self.frames.is_empty()
    }

    pub(super) async fn read_record(&mut self) {
        let mut bytes = Vec::new();
        self.receive(&mut bytes).await;
        self.frames.extend(self.assembler.feed(&bytes).unwrap());
    }

    pub(super) async fn receive(&mut self, bytes: &mut Vec<u8>) {
        self.noise
            .recv_chunk(&mut self.stream, bytes)
            .await
            .unwrap();
    }

    pub(super) async fn call(&mut self) -> EffectRef {
        match self.next().await {
            FedHeader::Call { effect, .. } => effect,
            other => panic!("expected a call, got {other:?}"),
        }
    }

    pub(super) async fn asked_about(&mut self, effect: &EffectRef) {
        assert!(matches!(self.next().await,
            FedHeader::EffectStatus { effect: asked } if asked == *effect));
    }
}

/// A valid catalog with this many entries more than the tests need.
fn catalog(padding: usize) -> Vec<u8> {
    let mut operations = vec![
        serde_json::json!({"name": "get", "kind": "query"}),
        serde_json::json!({"name": "put", "kind": "mutate"}),
    ];
    operations.extend(
        (0..padding).map(|i| serde_json::json!({"name": format!("other{i}"), "kind": "query"})),
    );
    serde_json::to_vec(&serde_json::json!({"modules": [{
        "module_id": "remote", "management": {"operations": operations}
    }]}))
    .unwrap()
}

/// An answer whose body didn't fit into the session.
pub(super) fn reply_without_body(effect: &EffectRef) -> Vec<u8> {
    call_frame_header(
        &effect.incarnation,
        effect.seq,
        "response",
        true,
        true,
        true,
    )
}

pub(super) fn reply(effect: &EffectRef) -> Vec<u8> {
    call_frame_header(
        &effect.incarnation,
        effect.seq,
        "response",
        true,
        true,
        false,
    )
}

pub(super) fn recorded(effect: &EffectRef) -> Vec<u8> {
    effect_status_result_header(
        &effect.incarnation,
        effect.seq,
        EPOCH,
        EffectStatusKind::Recorded,
        Some(CallFrameKind::Response),
        false,
        true,
    )
}

/// The answer to a question about a change whose outcome is longer than the
/// phone allows.
pub(super) fn too_long(effect: &EffectRef) -> Vec<u8> {
    effect_status_result_header(
        &effect.incarnation,
        effect.seq,
        EPOCH,
        EffectStatusKind::Recorded,
        Some(CallFrameKind::Response),
        true,
        true,
    )
}

/// A call that also reports how long it took.
pub(super) fn read(
    client: &Arc<Client>,
    session: &OriginSession,
) -> JoinHandle<(Result<Terminal, OriginCallError>, Duration)> {
    let (client, session) = (Arc::clone(client), session.clone());
    tokio::spawn(async move {
        let start = Instant::now();
        let body = br#"{"method":"get","params":{}}"#.to_vec();
        let result = client
            .call_unary(
                &session,
                "remote",
                CallSurface::Management,
                body,
                PATIENCE_MS,
            )
            .await;
        (result, start.elapsed())
    })
}

pub(super) fn change(client: &Arc<Client>, session: &OriginSession) -> Change {
    let (client, session) = (Arc::clone(client), session.clone());
    tokio::spawn(async move {
        let request = OriginRequest::Unary {
            surface: CallSurface::Management,
            body: br#"{"method":"put","params":{}}"#.to_vec(),
        };
        client
            .call_mutating_with_verdict(&session, "remote", request, in_turn(), PATIENCE_MS)
            .await
    })
}

pub(super) fn assert_took(actual: Duration, expected: Duration) {
    assert!(
        actual >= expected && actual <= expected + Duration::from_millis(50),
        "took {actual:?} instead of {expected:?}"
    );
}

pub(super) fn assert_given_up<T: std::fmt::Debug>(
    result: Result<T, OriginCallError>,
    call: &EffectRef,
) {
    assert!(
        matches!(&result, Err(OriginCallError::OutcomeUnknown { effect, .. }) if effect == call),
        "{result:?}"
    );
    assert_eq!(
        unknown_cause(&result.unwrap_err()),
        UnknownCause::DeadlinePassed
    );
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_arrives_slowly_reaches_its_caller() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut computer) = SlowComputer::ready(&client, &Keys::new()).await;
    let page = vec![7; 20 * 1024];

    let pending = read(&client, &session);
    let effect = computer.call().await;
    sleep(secs(3)).await;
    computer
        .send_slowly(&reply(&effect), &page, [secs(1); 20])
        .await;
    let (answer, took) = pending.await.unwrap();
    assert_eq!(answer.unwrap().body, page);
    assert_took(took, secs(23));

    // The same for the answer to a change, which is also saved.
    let pending = change(&client, &session);
    let effect = computer.call().await;
    computer
        .send_slowly(&reply(&effect), &page, [secs(1); 20])
        .await;
    let (answer, verdict) = pending.await.unwrap().unwrap();
    assert_eq!((answer.body, verdict), (page, MutationVerdict::Ran));
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Recorded { .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn a_small_answer_waits_behind_the_long_one_of_another_call() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut computer) = SlowComputer::ready(&client, &Keys::new()).await;
    let long = read(&client, &session);
    let long_call = computer.call().await;
    let small = read(&client, &session);
    let small_call = computer.call().await;
    computer
        .send_slowly(&reply(&long_call), &[7; 20 * 1024], [secs(1); 20])
        .await;
    computer.send(&reply(&small_call), b"small").await;
    assert_eq!(small.await.unwrap().0.unwrap().body, b"small");
    assert_eq!(long.await.unwrap().0.unwrap().body.len(), 20 * 1024);
}

#[tokio::test(start_paused = true)]
async fn recovery_waits_for_a_status_answer_behind_a_long_catalog() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let keys = Keys::new();
    let effect = dial_ordinary::seed_leaf_recovery(&client, keys.computer.public()).await;
    let (opening, mut computer) = SlowComputer::connect(&client, &keys).await;
    computer.asked_about(&effect).await;
    computer
        .send_slowly(&catalog_header(1), &catalog(200), [secs(1); 20])
        .await;
    computer.send(&recorded(&effect), b"{}").await;
    let session = opening.await.unwrap().unwrap();
    assert!(session.applied_catalog().is_some());
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Recorded { .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn a_change_waits_for_its_outcome_behind_the_catalog_of_the_next_session() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let keys = Keys::new();
    let (session, mut first) = SlowComputer::ready(&client, &keys).await;
    let pending = change(&client, &session);
    let effect = first.call().await;
    drop(first);
    // Time without a connection counts.
    sleep(secs(3)).await;
    let (opening, mut second) = SlowComputer::connect(&client, &keys).await;
    second.asked_about(&effect).await;
    second
        .send_slowly(&catalog_header(2), &catalog(200), [secs(1); 20])
        .await;
    second.send(&recorded(&effect), b"{}").await;
    let (answer, verdict) = pending.await.unwrap().unwrap();
    assert_eq!(
        (&answer.body[..], verdict),
        (&b"{}"[..], MutationVerdict::Ran)
    );
    opening.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_live_change_waits_for_its_status_behind_a_long_frame() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut computer) = SlowComputer::ready(&client, &Keys::new()).await;
    let pending = change(&client, &session);
    let effect = computer.call().await;
    let unsure = call_frame_header(&effect.incarnation, effect.seq, "error", false, true, false);
    let lost = br#"{"code":"fed_dispatch_ambiguous","message":"lost local result"}"#;
    computer.send(&unsure, lost).await;
    computer.asked_about(&effect).await;
    computer
        .send_slowly(&catalog_header(2), &catalog(200), [secs(1); 20])
        .await;
    computer.send(&recorded(&effect), b"{}").await;
    let (_, verdict) = pending.await.unwrap().unwrap();
    assert_eq!(verdict, MutationVerdict::Ran);
    assert!(!session.handle.is_closed());
}

#[tokio::test(start_paused = true)]
async fn a_computer_that_stops_in_the_middle_of_an_answer_is_given_up() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut computer) = SlowComputer::ready(&client, &Keys::new()).await;
    let pending = read(&client, &session);
    let effect = computer.call().await;
    let wire = encode_frame(&reply(&effect), &[7; 20 * 1024]).unwrap();
    computer.send_parts(&wire, &[secs(1); 20], 3).await;
    let (result, took) = pending.await.unwrap();
    assert_given_up(result, &effect);
    // One second before the first record counts, and the time between the
    // first and the third doesn't.
    assert_took(took, PATIENCE + secs(2) + RECORD_GAP);
}

#[tokio::test(start_paused = true)]
async fn small_frames_give_a_call_that_nobody_answers_no_time() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut computer) = SlowComputer::ready(&client, &Keys::new()).await;
    let pending = read(&client, &session);
    let effect = computer.call().await;
    let unknown = EffectRef {
        seq: 1_000,
        ..effect.clone()
    };
    // Only the long frame counts, which takes two seconds.
    computer
        .send_slowly(&reply(&unknown), &[7; 3 * 1024], [secs(1); 3])
        .await;
    for turn in 2.. {
        if pending.is_finished() {
            break;
        }
        computer.send(br#"{"type":"keepalive"}"#, b"").await;
        computer.send(&reply(&unknown), b"small").await;
        computer.send(&catalog_header(turn), &catalog(0)).await;
        sleep(Duration::from_millis(500)).await;
    }
    let (result, took) = pending.await.unwrap();
    assert_given_up(result, &effect);
    assert_took(took, PATIENCE + secs(2) + AFTER_LAST_BYTE);
    assert!(!session.handle.is_closed());
}

#[tokio::test(start_paused = true)]
async fn frames_without_end_hold_a_call_up_for_ten_minutes_at_most() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut computer) = SlowComputer::ready(&client, &Keys::new()).await;
    let pending = read(&client, &session);
    let effect = computer.call().await;
    let unknown = EffectRef {
        seq: 1_000,
        ..effect.clone()
    };
    while !pending.is_finished() {
        computer
            .send_slowly(&reply(&unknown), &[7; 10 * 1024], [secs(1); 10])
            .await;
    }
    let (result, took) = pending.await.unwrap();
    assert_given_up(result, &effect);
    assert_took(took, PATIENCE + secs(600));
}

#[tokio::test(start_paused = true)]
async fn a_change_whose_late_deadline_passes_stays_unknown_for_recovery() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let keys = Keys::new();
    let (session, mut computer) = SlowComputer::ready(&client, &keys).await;
    let start = Instant::now();
    let pending = change(&client, &session);
    let effect = computer.call().await;
    let wire = encode_frame(&reply(&effect), &[7; 20 * 1024]).unwrap();
    computer.send_parts(&wire, &[secs(1); 20], 3).await;
    let result = pending.await.unwrap();
    assert_took(start.elapsed(), PATIENCE + secs(2) + RECORD_GAP);
    assert_eq!(
        result.as_ref().unwrap_err().verdict(),
        MutationVerdict::Unknown
    );
    assert_given_up(result, &effect);
    assert!(matches!(
        row_state(&client, effect.clone()).await,
        SendLogState::Unsettled
    ));

    // The next session asks for the outcome and doesn't send the change again.
    let (opening, mut next) = SlowComputer::connect(&client, &keys).await;
    next.asked_about(&effect).await;
    next.send(&recorded(&effect), b"{}").await;
    opening.await.unwrap().unwrap();
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Recorded { .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn a_call_dropped_while_its_answer_arrives_is_still_cancelled() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (session, mut computer) = SlowComputer::ready(&client, &Keys::new()).await;
    let pending = read(&client, &session);
    let effect = computer.call().await;
    let wire = encode_frame(&reply(&effect), &[7; 20 * 1024]).unwrap();
    // The plain deadline has passed by now.
    computer.send_parts(&wire, &[secs(1); 20], 8).await;
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert!(matches!(computer.next().await,
        FedHeader::CallCancel { effect: cancelled } if cancelled == effect));
}
