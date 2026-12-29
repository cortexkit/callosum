// A change that the peer still runs when the connection is back. This computer
// has its real connection manager and call handler, and the peer is played by
// hand on a paused clock.

use super::*;
use subc_client_rs::HandlerOutcome;
use tokio::task::JoinHandle;

const GUARD: Duration = Duration::from_secs(30);
/// How long a peer holds its answer while the change runs.
const HELD: Duration = Duration::from_secs(3);
const LONG_MS: u64 = 300_000;

/// What the peer says when it is asked what became of a change.
#[derive(Clone, Copy)]
enum Answer {
    /// The change still runs. The peer waits for its outcome first.
    Runs,
    Ran,
    /// The peer can't say. It was started again, or it is an older one that
    /// doesn't tell a change that still runs from one that it lost.
    CannotSay,
    NeverHadIt,
}

struct Origin {
    root: PathBuf,
    store: Arc<FedStore>,
    manager: ConnectionManager,
    active: Option<ActivePeerSession>,
    dormant: Option<DormantPeerState>,
    peer: ActivationPeer,
    epoch: String,
    handler: Arc<ReexportHandler>,
}

/// A new connection between the two computers, up to its hello.
async fn connection(store: &FedStore) -> (PreparedSession, ActivationPeer) {
    let keys = [(); 2].map(|()| Arc::new(DeviceKeypair::generate().unwrap()));
    let (mut near, mut far) = tokio::io::duplex(1 << 20);
    let pinned = [keys[0].public()];
    let (near_noise, far_noise) = tokio::join!(
        initiate(&mut near, keys[0].clone(), keys[1].public()),
        respond(&mut far, keys[1].clone(), &pinned),
    );
    let (mut near_noise, mut far_noise) = (near_noise.unwrap(), far_noise.unwrap());
    let ours = params("local", store.incarnation(), &[FEATURE_EFFECTS_V1], 60_000);
    let theirs = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
    let (near_agreed, far_agreed) = tokio::join!(
        exchange_hello(&mut near, &mut near_noise, &ours),
        exchange_hello(&mut far, &mut far_noise, &theirs),
    );
    let prepared = PreparedSession {
        hub_pairing: None,
        limits: None,
        settled_hello_log: None,
        remote_pairing_generation: None,
        stream: Box::new(near),
        noise: near_noise,
        negotiated: near_agreed.unwrap(),
        ours,
        candidate: SessionCandidate {
            connection_attempt_id_hex: None,
            initiator_pubkey: keys[0].public(),
        },
        source: CandidateSource::StaticProfile,
        carrier: CarrierKind::Tcp,
        own_record_hello: OwnRecordHello::default(),
    };
    let peer = ActivationPeer {
        stream: far,
        noise: far_noise,
        records: RecordReader::new(),
        assembler: FrameAssembler::new(far_agreed.unwrap().peer_max_body_bytes as usize),
        pending: VecDeque::new(),
    };
    (prepared, peer)
}

async fn asked_about(peer: &mut ActivationPeer, effect: &EffectRef) {
    match peer.next_effect_frame(GUARD).await.header {
        FedHeader::EffectStatus { effect: asked } => assert_eq!(&asked, effect),
        other => panic!("expected a question about {effect:?}, got {other:?}"),
    }
}

async fn says(peer: &mut ActivationPeer, epoch: &str, effect: &EffectRef, answer: Answer) {
    let result = |status, kind, complete| {
        let (incarnation, seq) = (&effect.incarnation, effect.seq);
        effect_status_result_header(incarnation, seq, epoch, status, kind, false, complete)
    };
    let (header, body): (_, &[u8]) = match answer {
        Answer::Runs => {
            tokio::time::sleep(HELD).await;
            let (incarnation, seq) = (&effect.incarnation, effect.seq);
            let header = fed_core::session::effect_status_running_header(incarnation, seq, epoch);
            (header, b"")
        }
        Answer::Ran => {
            let kind = Some(CallFrameKind::Response);
            (result(EffectStatusKind::Recorded, kind, true), b"done")
        }
        Answer::CannotSay => (result(EffectStatusKind::NotFound, None, false), b""),
        Answer::NeverHadIt => (result(EffectStatusKind::NotFound, None, true), b""),
    };
    peer.noise
        .send_all(&mut peer.stream, &encode_frame(&header, body).unwrap())
        .await
        .unwrap();
}

impl Origin {
    async fn new(deadline_ms: u64) -> Self {
        let (root, store, manager, _, _, health) = first_clean_activation_fixture().await;
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = Some(DeviceClass::Computer);
        manager.link.admission.publish_roster_entry(entry);
        let handler = Arc::new(ReexportHandler {
            session: manager.link.session.clone(),
            admission: Arc::clone(&manager.link.admission),
            settings: None,
            health,
            peer_name: "peer".to_string(),
            outbound: Arc::clone(&manager.link.outbound),
            store: Arc::clone(&store),
            this_computer: fed_core::causes::target(&"5".repeat(32), Some("Studio")),
            peer_fp: manager.peer().public_key.fingerprint(),
            remote_module: "remote".to_string(),
            route_surfaces: Arc::default(),
            route_claims: StdMutex::default(),
            claim_names: None,
            vault_callers: StdMutex::default(),
            offer: CurrentOffer::new(ModuleOffer {
                tool_modes: HashMap::from([
                    ("mutate".to_string(), WireExecutionMode::Mutating),
                    ("read".to_string(), WireExecutionMode::Pure),
                ]),
                ..Default::default()
            }),
            mutating_lane: Arc::clone(&manager.runtime.mutating_lane),
            live_recovery: manager.link.live_recovery(),
            deadline_ms,
            provider_generation: 0,
            metadata_parse_count: AtomicU64::new(0),
        });
        let (prepared, peer) = connection(&store).await;
        let mut origin = Self {
            root,
            store,
            manager,
            active: None,
            dormant: None,
            peer,
            epoch: prepared.negotiated.peer_ledger_epoch.clone(),
            handler,
        };
        origin.gets(prepared, &[]).await;
        assert!(origin.active.is_some());
        origin
    }

    /// The manager gets this connection. The peer is asked about these changes
    /// before the session opens.
    async fn gets(&mut self, prepared: PreparedSession, answers: &[(&EffectRef, Answer)]) {
        let (peer, epoch) = (&mut self.peer, &self.epoch);
        tokio::join!(
            self.manager
                .admit_prepared(&mut self.active, &mut self.dormant, prepared),
            async {
                for (effect, answer) in answers {
                    asked_about(peer, effect).await;
                    says(peer, epoch, effect, *answer).await;
                }
            }
        );
    }

    /// The connection breaks and comes back.
    async fn reconnects(&mut self, answers: &[(&EffectRef, Answer)]) {
        let old = self.active.as_ref().map(|active| active.handle.clone());
        let (prepared, peer) = connection(&self.store).await;
        self.peer = peer;
        timeout(GUARD, async {
            while old.as_ref().is_some_and(|old| !old.is_closed()) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the old session must notice that its connection is gone");
        self.gets(prepared, answers).await;
    }

    fn call(&self, name: &str, cancellation: CancellationToken) -> JoinHandle<HandlerOutcome> {
        let (handler, body) = (Arc::clone(&self.handler), call_body(name));
        tokio::spawn(async move { handler.handle_request(cancellation, body).await })
    }

    fn change(&self) -> JoinHandle<HandlerOutcome> {
        self.call("mutate", CancellationToken::new())
    }

    async fn arrives(&mut self) -> EffectRef {
        take_call(self.peer.next_effect_frame(GUARD).await).0
    }

    /// The peer is asked about this change on the open session.
    async fn asked(&mut self, effect: &EffectRef, answer: Answer) {
        asked_about(&mut self.peer, effect).await;
        says(&mut self.peer, &self.epoch, effect, answer).await;
    }

    fn state(&self, effect: &EffectRef) -> String {
        self.store.send_log_get(effect).unwrap().unwrap().state
    }

    async fn settles_as(&self, effect: &EffectRef, state: &str) {
        timeout(GUARD, async {
            while self.state(effect) != state {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} instead of {state}", self.state(effect)));
    }

    /// A new change goes out and comes back, and then nothing is owed.
    async fn goes_on(mut self) {
        let change = self.change();
        let effect = self.arrives().await;
        self.peer.send_terminal(&effect, b"next").await;
        assert_eq!(ends(change).await, response(b"next"));
        self.owes_nothing().await;
        self.stops().await;
    }

    async fn owes_nothing(&self) {
        let admission = &self.manager.link.admission;
        timeout(GUARD, async {
            while !admission.lock_state().guards.entries.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("every change must give back its place in the accounting");
        assert!(admission.obligations_clear());
        assert_eq!(admission.lock_state().guards.live_reservation_bytes, 0);
        assert!(self.manager.link.outbound.lock().await.is_empty());
    }

    async fn stops(mut self) {
        if let Some(active) = self.active.take() {
            active.handle.fence();
            timeout(GUARD, active.task).await.unwrap().unwrap();
        }
        self.manager.runtime.shared.shutdown.cancel();
        drop((self.manager, self.handler, self.store));
        std::fs::remove_dir_all(self.root).ok();
    }
}

async fn ends(call: JoinHandle<HandlerOutcome>) -> HandlerOutcome {
    timeout(GUARD, call)
        .await
        .expect("the caller must hear something")
        .unwrap()
}

fn response(body: &[u8]) -> HandlerOutcome {
    HandlerOutcome::Response(body.to_vec())
}

#[track_caller]
fn assert_unknown(outcome: HandlerOutcome, expected: &str) {
    assert!(
        matches!(&outcome, HandlerOutcome::Error { code, message }
            if code == expected && message.contains("[effect:")),
        "{outcome:?} is not {expected}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_caller_gets_the_answer_of_a_change_that_ran_on_over_a_reconnect() {
    let mut origin = Origin::new(LONG_MS).await;
    let first = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    assert!(origin.active.is_some(), "the session opens meanwhile");
    let second = origin.change();
    for _ in 0..3 {
        // A call of the second change would come before one of these questions.
        origin.asked(&effect, Answer::Runs).await;
    }
    assert!(!first.is_finished());
    assert_eq!(origin.state(&effect), "intent");
    let peer_fp = origin.manager.peer().public_key.fingerprint();
    let watermark = origin.store.send_log_settled_watermark(&peer_fp).unwrap();
    assert_eq!(watermark, None, "it would let the peer forget the change");

    origin.asked(&effect, Answer::Ran).await;
    let (second_effect, _, watermark) = take_call(origin.peer.next_effect_frame(GUARD).await);
    assert_ne!(second_effect, effect);
    assert_eq!(origin.state(&effect), "recorded");
    assert_eq!(watermark, Some(effect));
    assert_eq!(ends(first).await, response(b"done"));
    origin.peer.send_terminal(&second_effect, b"second").await;
    assert_eq!(ends(second).await, response(b"second"));
    origin.goes_on().await;
}

#[tokio::test(start_paused = true)]
async fn a_read_is_answered_while_a_change_runs_on_after_a_reconnect() {
    let mut origin = Origin::new(LONG_MS).await;
    let change = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    asked_about(&mut origin.peer, &effect).await;
    let read = origin.call("read", CancellationToken::new());
    let read_effect = origin.arrives().await;
    origin.peer.send_terminal(&read_effect, b"content").await;
    assert_eq!(ends(read).await, response(b"content"));
    assert!(!change.is_finished());
    says(&mut origin.peer, &origin.epoch, &effect, Answer::Ran).await;
    assert_eq!(ends(change).await, response(b"done"));
    origin.goes_on().await;
}

#[tokio::test(start_paused = true)]
async fn a_change_runs_on_over_two_broken_connections() {
    let mut origin = Origin::new(LONG_MS).await;
    let first = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    // The second break finds a question without an answer.
    asked_about(&mut origin.peer, &effect).await;
    let start = tokio::time::Instant::now();
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    assert!(
        start.elapsed() < HELD + Duration::from_secs(1),
        "the new session waited for the old question: {:?}",
        start.elapsed()
    );
    origin.asked(&effect, Answer::Runs).await;
    assert!(!first.is_finished());
    assert_eq!(origin.state(&effect), "intent");
    // The outcome is there when the third session opens.
    origin.reconnects(&[(&effect, Answer::Ran)]).await;
    assert_eq!(ends(first).await, response(b"done"));
    origin.goes_on().await;
}

#[tokio::test(start_paused = true)]
async fn a_change_that_runs_longer_than_its_caller_waits_is_settled() {
    let mut origin = Origin::new(20_000).await;
    let start = tokio::time::Instant::now();
    let first = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    // The last answer comes after the caller has given up.
    while !first.is_finished() {
        assert!(start.elapsed() < GUARD, "the caller waits too long");
        assert_eq!(origin.state(&effect), "intent");
        origin.asked(&effect, Answer::Runs).await;
    }
    assert!(start.elapsed() >= Duration::from_secs(25));
    assert_unknown(ends(first).await, "fed_deadline");
    origin.settles_as(&effect, "ambiguous").await;
    assert!(origin.peer.no_effect_frame_for(GUARD).await);
    assert!(!origin.active.as_ref().unwrap().handle.is_closed());
    origin.goes_on().await;
}

#[tokio::test(start_paused = true)]
async fn a_change_that_a_restarted_peer_lost_is_unknown() {
    let mut origin = Origin::new(LONG_MS).await;
    let change = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    origin.asked(&effect, Answer::Runs).await;
    assert!(!change.is_finished());
    origin.reconnects(&[(&effect, Answer::CannotSay)]).await;
    assert_unknown(ends(change).await, "fed_dispatch_ambiguous");
    assert_eq!(origin.state(&effect), "ambiguous");
    origin.goes_on().await;
}

#[tokio::test(start_paused = true)]
async fn an_older_peer_that_does_not_say_that_a_change_runs_is_asked_once() {
    let mut origin = Origin::new(LONG_MS).await;
    let change = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::CannotSay)]).await;
    assert_unknown(ends(change).await, "fed_dispatch_ambiguous");
    assert_eq!(origin.state(&effect), "ambiguous");
    assert!(origin.peer.no_effect_frame_for(GUARD).await);
    origin.goes_on().await;
}

/// A cancel can't stop a change that already runs, on this session or on the
/// one that carried it. It only ends the wait.
#[tokio::test(start_paused = true)]
async fn a_cancel_after_the_reconnect_ends_the_wait_with_the_next_answer() {
    let mut origin = Origin::new(LONG_MS).await;
    let cancellation = CancellationToken::new();
    let change = origin.call("mutate", cancellation.clone());
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    origin.asked(&effect, Answer::Runs).await;
    asked_about(&mut origin.peer, &effect).await;
    assert!(!change.is_finished());
    cancellation.cancel();
    says(&mut origin.peer, &origin.epoch, &effect, Answer::Runs).await;
    assert_unknown(ends(change).await, "fed_dispatch_ambiguous");
    assert_eq!(origin.state(&effect), "ambiguous");
    origin.goes_on().await;
}

#[tokio::test(start_paused = true)]
async fn a_change_whose_caller_is_gone_is_settled_at_the_reconnect() {
    let mut origin = Origin::new(LONG_MS).await;
    let change = origin.change();
    let effect = origin.arrives().await;
    change.abort();
    assert!(change.await.unwrap_err().is_cancelled());
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    assert_eq!(origin.state(&effect), "ambiguous");
    assert!(origin.peer.no_effect_frame_for(GUARD).await);
    origin.goes_on().await;
}

#[tokio::test(start_paused = true)]
async fn a_change_whose_caller_goes_away_after_the_reconnect_is_settled() {
    let mut origin = Origin::new(LONG_MS).await;
    let first = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    asked_about(&mut origin.peer, &effect).await;
    first.abort();
    let second = origin.change();
    says(&mut origin.peer, &origin.epoch, &effect, Answer::Runs).await;
    // No change goes out while the row is open, although the caller that held
    // the place for changes is gone.
    let second_effect = origin.arrives().await;
    assert_eq!(origin.state(&effect), "ambiguous");
    origin.peer.send_terminal(&second_effect, b"second").await;
    assert_eq!(ends(second).await, response(b"second"));
    origin.goes_on().await;
}

/// A peer that stops answering ends the session, so that the recovery of the
/// next one asks again.
#[tokio::test(start_paused = true)]
async fn a_question_without_an_answer_leaves_the_change_to_the_next_session() {
    let mut origin = Origin::new(LONG_MS).await;
    let change = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    asked_about(&mut origin.peer, &effect).await;
    let handle = origin.active.as_ref().unwrap().handle.clone();
    timeout(GUARD, async {
        while !handle.is_closed() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the session must end");
    assert!(!change.is_finished());
    assert_eq!(origin.state(&effect), "intent");
    origin.reconnects(&[(&effect, Answer::Ran)]).await;
    assert_eq!(ends(change).await, response(b"done"));
    origin.goes_on().await;
}

/// The peer's records contradict this computer's. The session doesn't open, so
/// nobody could ask about the change again.
#[tokio::test(start_paused = true)]
async fn a_change_that_runs_at_a_poisoned_epoch_is_settled() {
    let mut origin = Origin::new(LONG_MS).await;
    let known = origin.change();
    let known_effect = origin.arrives().await;
    origin.peer.send_terminal(&known_effect, b"known").await;
    assert_eq!(ends(known).await, response(b"known"));
    let change = origin.change();
    let effect = origin.arrives().await;
    // The contradiction ends this connection at once.
    origin
        .reconnects(&[(&known_effect, Answer::NeverHadIt)])
        .await;
    assert!(origin.active.is_none());
    assert!(!change.is_finished());
    // A later answer that makes sense doesn't clear the mark.
    origin
        .reconnects(&[(&known_effect, Answer::Ran), (&effect, Answer::Runs)])
        .await;
    assert_unknown(ends(change).await, "fed_dispatch_ambiguous");
    assert_eq!(origin.state(&effect), "ambiguous");
    assert!(origin.active.is_none());
    origin.owes_nothing().await;
    origin.stops().await;
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_does_not_wait_for_a_change_that_runs_on() {
    let mut origin = Origin::new(LONG_MS).await;
    let change = origin.change();
    let effect = origin.arrives().await;
    origin.reconnects(&[(&effect, Answer::Runs)]).await;
    asked_about(&mut origin.peer, &effect).await;
    let start = tokio::time::Instant::now();
    let (active, dormant) = (origin.active.take(), origin.dormant.take());
    let lock = Arc::clone(&origin.manager.link.recovery_lock);
    let Origin {
        root,
        store,
        manager,
        peer,
        handler,
        ..
    } = origin;
    manager.runtime.shared.shutdown.cancel();
    timeout(GUARD, manager.close_active_for_shutdown(active, dormant))
        .await
        .expect("the shutdown must end");
    drop(
        timeout(GUARD, lock.lock())
            .await
            .expect("nobody asks any more"),
    );
    assert!(start.elapsed() < HELD, "{:?}", start.elapsed());
    let row = store.send_log_get(&effect).unwrap().unwrap();
    assert_eq!(row.state, "intent", "the next start asks again");
    change.abort();
    let _ = change.await;
    drop((handler, peer, store));
    std::fs::remove_dir_all(root).ok();
}
