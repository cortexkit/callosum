// Regression tests for the computer pairing runtime: hold bounds, the shared
// failed-trial limits, failures after the claim, the confirmation deadline
// around the grant, serialized opens, shutdown and cancellation, strict frame
// reading, the relay grant path and the dialer's candidates. Included into
// `cpair_runtime::tests::audit`.

use super::*;
use fed_core::cpair::CPAIR_HEADER_MAX;
use std::net::{IpAddr, Ipv4Addr};

/// A message 1 framed as the listener reads it: a 96-byte outer record.
fn framed(message1: &[u8; MESSAGE_1_LEN]) -> Vec<u8> {
    let mut record = (MESSAGE_1_LEN as u32).to_le_bytes().to_vec();
    record.extend_from_slice(message1);
    record
}

async fn wait_open_within(computer: &Computer, id: i64, bound: Duration) -> CpairWindow {
    tokio::time::timeout(bound, async {
        loop {
            let row = computer.window(id);
            if row.state == CpairState::Open {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("window {id} still {:?}", computer.window(id).state))
}

/// Whether a fresh, valid message 1 from `from` takes a hold on `to`'s
/// window and gets message 2.
async fn claimable(from: &Computer, to: &Computer) -> bool {
    let message1 = recorded_message_1(&from.keypair, to.key()).await;
    let (mut ours, mut theirs) = tokio::io::duplex(4096);
    let accepted = try_accept(
        &mut theirs,
        &message1,
        &to.keypair,
        &to.hub,
        Instant::now(),
        true,
    )
    .await;
    drop(ours.shutdown().await);
    accepted.is_some()
}

// ---- 1. a provisional hold never outlives its bound ----

/// The hold's store write finishes after the listener's deadline dropped
/// `try_accept`: the hold it leaves behind lapses at its own durable bound,
/// and the window is claimable again.
#[tokio::test]
async fn a_hold_written_after_its_caller_timed_out_lapses_within_the_hold_bound() {
    let (a, b) = pair().await;
    let window = b.open(a.key());
    shorten_hold(&b.hub, Duration::from_millis(600));
    *b.hub.test_hooks.hold_write_delay.lock().unwrap() = Some(Duration::from_millis(300));
    let message1 = recorded_message_1(&a.keypair, b.key()).await;
    let (_ours, mut theirs) = tokio::io::duplex(4096);
    let cancelled = tokio::time::timeout(
        Duration::from_millis(100),
        try_accept(
            &mut theirs,
            &message1,
            &b.keypair,
            &b.hub,
            Instant::now(),
            true,
        ),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the caller gave up during the hold write"
    );
    // The blocking write still lands and holds the window.
    tokio::time::timeout(Duration::from_secs(30), async {
        while b.window(window.id).state != CpairState::Held {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the detached hold write committed");
    *b.hub.test_hooks.hold_write_delay.lock().unwrap() = None;
    let row = wait_open_within(&b, window.id, Duration::from_secs(30)).await;
    assert_eq!(row.owner, None);
    assert!(claimable(&a, &b).await, "the same window takes a new hold");
}

/// `try_accept` is dropped while message 2 is being written: the hold is
/// released and the window is claimable again within the hold bound.
#[tokio::test]
async fn a_hold_dropped_while_message_2_is_written_lapses_within_the_hold_bound() {
    let (a, b) = pair().await;
    let window = b.open(a.key());
    shorten_hold(&b.hub, Duration::from_millis(600));
    let message1 = recorded_message_1(&a.keypair, b.key()).await;
    // Room for less than message 2, and nobody reads: the write blocks.
    let (_ours, mut theirs) = tokio::io::duplex(16);
    let cancelled = tokio::time::timeout(
        Duration::from_millis(300),
        try_accept(
            &mut theirs,
            &message1,
            &b.keypair,
            &b.hub,
            Instant::now(),
            true,
        ),
    )
    .await;
    assert!(cancelled.is_err(), "the caller gave up during message 2");
    wait_open_within(&b, window.id, Duration::from_secs(30)).await;
    assert!(claimable(&a, &b).await, "the same window takes a new hold");
}

// ---- 2. the shared failed-trial limits cover computer pairing ----

/// Run the listener's trials on one framed message 1 from `source` and
/// report whether any byte came back.
async fn trial_from(
    b: &Computer,
    message1: &[u8; MESSAGE_1_LEN],
    source: IpAddr,
    limits: &crate::qr_pairing::TrialLimits,
) -> (bool, Vec<u8>) {
    let (mut ours, mut theirs) = tokio::io::duplex(4096);
    ours.write_all(&framed(message1)).await.unwrap();
    let accepted = crate::qr_pairing::accept_with_computer_pairing(
        &mut theirs,
        &b.keypair,
        &[],
        Arc::clone(&b.store),
        SocketAddr::new(source, 40000),
        limits,
        Some((&b.hub, Instant::now())),
        None,
    )
    .await;
    drop(theirs);
    let mut reply = Vec::new();
    let _ = ours.read_to_end(&mut reply).await;
    (accepted.is_ok(), reply)
}

#[tokio::test]
async fn limited_sources_get_zero_bytes_and_no_hold() {
    let (a, b) = pair().await;
    let window = b.open(a.key());
    let message1 = recorded_message_1(&a.keypair, b.key()).await;

    // A source past its own failed-trial limit.
    let limits = crate::qr_pairing::TrialLimits::default();
    let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    for _ in 0..6 {
        limits.allowed_for_test(source, true);
    }
    let (accepted, reply) = trial_from(&b, &message1, source, &limits).await;
    assert!(!accepted && reply.is_empty(), "per-source limit");
    assert_eq!(b.window(window.id).state, CpairState::Open);

    // Every source together past the global limit.
    let limits = crate::qr_pairing::TrialLimits::default();
    for n in 0..256u32 {
        limits.allowed_for_test(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)), true);
    }
    let fresh = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let (accepted, reply) = trial_from(&b, &message1, fresh, &limits).await;
    assert!(!accepted && reply.is_empty(), "global limit");
    assert_eq!(b.window(window.id).state, CpairState::Open);

    // A full source table, after the global count started a new period.
    let limits = crate::qr_pairing::TrialLimits::default();
    tokio::time::pause();
    // A check that records nothing starts the global period.
    limits.allowed_for_test(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), false);
    tokio::time::advance(Duration::from_secs(30)).await;
    for n in 0..4096u32 {
        limits.allowed_for_test(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + n)), true);
    }
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    let (accepted, reply) = trial_from(&b, &message1, fresh, &limits).await;
    assert!(!accepted && reply.is_empty(), "full source table");
    assert_eq!(b.window(window.id).state, CpairState::Open);

    // Unlimited, the same message 1 is answered: the refusals above came
    // from the limits.
    let limits = crate::qr_pairing::TrialLimits::default();
    let (accepted, reply) = trial_from(&b, &message1, fresh, &limits).await;
    assert!(accepted && !reply.is_empty());
}

// ---- 3. a failure after ownership fails the window for good ----

#[tokio::test]
async fn a_journal_lock_failure_at_the_grant_fails_the_window() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    // Something that can't be opened as the retirement journal.
    let journal = b.dir.join("roster-retirements.jsonl");
    let _ = std::fs::remove_file(&journal);
    std::fs::create_dir_all(&journal).unwrap();
    confirm(&a, id_a, true).await;
    confirm(&b, id_b, true).await;
    assert!(matches!(
        b.wait_status(id_b, WatchState::is_terminal).await,
        WatchState::Failed { .. }
    ));
    assert_eq!(b.window(id_b).state, CpairState::Failed);
    assert_eq!(b.roster(a.key()), None);
    assert!(b.paired_devices().is_empty());
}

#[tokio::test]
async fn a_consume_failure_after_ownership_fails_the_window() {
    let (a, b) = pair().await;
    let window = b.open(a.key());
    b.hub.test_hooks.fail_consume.store(true, Ordering::SeqCst);
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let h = dialer.noise.handshake_hash();
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &[1; 32], &[0xaa; 16]),
        })
        .await;
    assert_eq!(dialer.recv().await, Some(CpairFrame::Bye(ByeCode::Failed)));
    assert!(matches!(
        b.wait_status(window.id, WatchState::is_terminal).await,
        WatchState::Failed { .. }
    ));
    assert_eq!(b.window(window.id).state, CpairState::Failed);
    assert_eq!(b.roster(a.key()), None);
}

// ---- 4. the 120 s confirmation limit covers the grant ----

/// The legacy grant fixture lets both confirmations reach a held writer lock.
/// Neither side may grant after its confirmation deadline.
#[tokio::test]
async fn a_grant_waiting_past_the_deadline_grants_nothing_in_either_role() {
    let (a, b) = ordered_keys();
    let (key_a, key_b) = (a.public(), b.public());
    let a =
        Computer::with_grant_fixture(a, &[(key_b, "Computer B")], 0xaa, None, false, true).await;
    let b =
        Computer::with_grant_fixture(b, &[(key_a, "Computer A")], 0xbb, None, false, true).await;
    let (id_a, id_b) = to_code(&a, &b).await;
    let lock_a = Arc::clone(&a.profile_lock).lock_owned().await;
    let lock_b = Arc::clone(&b.profile_lock).lock_owned().await;
    confirm(&a, id_a, true).await;
    confirm(&b, id_b, true).await;
    // Let both sessions reach the grant and wait on the lock.
    tokio::time::sleep(Duration::from_millis(500)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(CONFIRM_DEADLINE_MS + 1_000)).await;
    tokio::time::resume();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop((lock_a, lock_b));
    for (computer, id, peer) in [(&a, id_a, b.key()), (&b, id_b, a.key())] {
        let state = computer.wait_status(id, WatchState::is_terminal).await;
        assert_eq!(state, WatchState::Expired { by: "here".into() });
        assert_eq!(computer.roster(peer), None);
        assert_eq!(
            std::fs::read(&computer.profile).unwrap(),
            br#"{"peers":[]}"#
        );
        assert!(computer.paired_devices().is_empty());
    }
}

/// The grant transaction judges the deadline by the clock when it runs, not
/// by a time sampled before it waited for its locks.
#[tokio::test]
async fn the_grant_transaction_rechecks_the_deadline_with_a_fresh_clock() {
    let (a, b) = pair().await;
    let claimed = now_ms() - CONFIRM_DEADLINE_MS - 1_000;
    let window = a
        .store
        .cpair_open(a.key(), b.key(), claimed)
        .unwrap()
        .unwrap();
    assert!(a
        .store
        .cpair_take_ownership(window.id, window.generation, "a1", None, claimed)
        .unwrap());
    assert!(a
        .store
        .cpair_consume(window.id, window.generation, "a1")
        .unwrap());
    let outcome = a
        .store
        .cpair_grant(
            window.id,
            window.generation,
            "a1",
            b.key(),
            &a.mid,
            &b.mid,
            "prompt",
            false,
            claimed + 1_000,
        )
        .unwrap();
    assert!(matches!(outcome, CpairGrantOutcome::Refused(_)));
    assert_eq!(a.window(window.id).state, CpairState::Expired);
    assert_eq!(a.roster(b.key()), None);
}

// ---- 5. opens are serialized ----

/// An older open that finishes after a newer one never retires the newer
/// window or registers its own ended one.
#[tokio::test]
async fn an_older_open_never_retires_a_newer_window() {
    let (a, b) = pair().await;
    let (reached_tx, reached) = std::sync::mpsc::channel();
    let (resume, resume_rx) = std::sync::mpsc::channel();
    *b.hub.test_hooks.open_pause.lock().unwrap() = Some((reached_tx, resume_rx));
    let first = tokio::task::spawn_blocking({
        let hub = Arc::clone(&b.hub);
        let target = a.key();
        move || hub.open(target).unwrap()
    });
    tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the first open paused after its store write");
    let second = tokio::task::spawn_blocking({
        let hub = Arc::clone(&b.hub);
        let target = a.key();
        move || hub.open(target).unwrap()
    });
    // Give the second open the chance to finish first.
    tokio::time::sleep(Duration::from_millis(500)).await;
    resume.send(()).unwrap();
    let first = first.await.unwrap();
    let second = second.await.unwrap();
    let active = b
        .store
        .cpair_active(now_ms())
        .unwrap()
        .expect("an active window");
    assert_eq!(
        active.id,
        first.id.max(second.id),
        "the newest window is active"
    );
    let live: Vec<i64> = b.hub.live().keys().copied().collect();
    assert_eq!(live, vec![active.id], "exactly the active window is live");
    assert!(!b.status(active.id).is_terminal());
    let older = first.id.min(second.id);
    assert!(b.status(older).is_terminal());
}

// ---- 6. shutdown and window cancellation reach every pairing task ----

/// A listener that accepts and never answers, so a dial waits in setup.
async fn black_hole() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    (addr, task)
}

async fn dial_loops_settle_at(computer: &Computer, running: isize) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while computer.hub.test_hooks.dial_loops.load(Ordering::SeqCst) != running {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{} dial loops still running, expected {running}",
            computer.hub.test_hooks.dial_loops.load(Ordering::SeqCst)
        )
    });
}

#[tokio::test]
async fn replacing_or_shutting_down_stops_a_dial_in_setup() {
    let (a, b) = pair().await;
    let (hole, _hole) = black_hole().await;
    *a.hub.test_hooks.direct_candidates.lock().unwrap() = Some(vec![hole.to_string()]);
    a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    a.open(b.key());
    dial_loops_settle_at(&a, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The replacement's own loop starts; the old one stops at once.
    a.open(b.key());
    tokio::time::sleep(Duration::from_millis(50)).await;
    dial_loops_settle_at(&a, 1).await;
    a.shutdown.cancel();
    dial_loops_settle_at(&a, 0).await;
}

#[tokio::test]
async fn shutdown_releases_a_held_window() {
    let (a, b) = pair().await;
    let window = b.open(a.key());
    let mut m = TcpStream::connect(b.addr).await.unwrap();
    send_record(&mut m, &recorded_message_1(&a.keypair, b.key()).await).await;
    let mut message2 = [0; 4 + MESSAGE_2_LEN];
    m.read_exact(&mut message2).await.unwrap();
    assert_eq!(b.window(window.id).state, CpairState::Held);
    b.shutdown.cancel();
    wait_open_within(&b, window.id, Duration::from_secs(30)).await;
}

#[tokio::test]
async fn replacing_a_held_window_ends_its_session() {
    let (a, b) = pair().await;
    let window = b.open(a.key());
    let mut m = TcpStream::connect(b.addr).await.unwrap();
    send_record(&mut m, &recorded_message_1(&a.keypair, b.key()).await).await;
    let mut message2 = [0; 4 + MESSAGE_2_LEN];
    m.read_exact(&mut message2).await.unwrap();
    b.open(a.key());
    assert_eq!(b.window(window.id).state, CpairState::Expired);
    assert!(
        read_to_close(&mut m, Duration::from_secs(30))
            .await
            .is_some(),
        "the held session closed"
    );
}

/// Reach the code on B with a scripted dialer; B's window is consumed.
async fn scripted_to_code(a: &Computer, b: &Computer) -> (i64, ScriptedDialer) {
    let window = b.open(a.key());
    let mut dialer = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let h = dialer.noise.handshake_hash();
    let (n_i, mid_a) = ([0x07; 32], [0xaa; 16]);
    dialer
        .send(CpairFrame::Commit {
            commit: commitment(&h, &n_i, &mid_a),
        })
        .await;
    assert!(matches!(
        dialer.recv().await,
        Some(CpairFrame::Nonce { .. })
    ));
    dialer
        .send(CpairFrame::Reveal {
            nonce: n_i,
            machine_id: mid_a,
        })
        .await;
    b.wait_status(window.id, |state| matches!(state, WatchState::Code { .. }))
        .await;
    (window.id, dialer)
}

#[tokio::test]
async fn shutdown_fails_a_consumed_window_for_good() {
    let (a, b) = pair().await;
    let (id, mut dialer) = scripted_to_code(&a, &b).await;
    b.shutdown.cancel();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), dialer.recv())
            .await
            .expect("B ended the attempt"),
        Some(CpairFrame::Bye(ByeCode::Failed))
    );
    assert_eq!(b.window(id).state, CpairState::Failed);
    assert_eq!(b.status(id), failed("interrupted"));
    assert!(
        b.hub.drain(Duration::from_secs(30)).await,
        "every pairing task ended"
    );
}

#[tokio::test]
async fn replacing_a_consumed_window_ends_its_session() {
    let (a, b) = pair().await;
    let (id, mut dialer) = scripted_to_code(&a, &b).await;
    b.open(a.key());
    assert_eq!(dialer.recv().await, Some(CpairFrame::Bye(ByeCode::Expired)));
    assert_eq!(b.status(id), WatchState::Expired { by: "here".into() });
}

// ---- 7. a frame buffered behind the peer's confirmation ----

#[tokio::test]
async fn a_second_confirmation_in_the_same_record_grants_nothing() {
    let (a, b) = pair().await;
    let (id, mut dialer) = scripted_to_code(&a, &b).await;
    confirm(&b, id, true).await;
    assert_eq!(
        dialer.recv().await,
        Some(CpairFrame::Confirm { matched: true }),
        "B's own yes went out first"
    );
    let both = [
        CpairFrame::Confirm { matched: true }.encode(),
        CpairFrame::Confirm { matched: true }.encode(),
    ]
    .concat();
    dialer
        .noise
        .send_all(&mut dialer.stream, &both)
        .await
        .unwrap();
    assert_eq!(dialer.recv().await, Some(CpairFrame::Bye(ByeCode::Failed)));
    assert_eq!(b.status(id), failed("protocol"));
    assert_eq!(b.roster(a.key()), None);
    assert!(b.paired_devices().is_empty());
}

// ---- 8. an oversized header is refused before it is buffered ----

#[tokio::test]
async fn an_oversized_header_is_refused_before_it_is_buffered() {
    let (a, b) = ordered_keys();
    let (mut ours, mut theirs) = tokio::io::duplex(1 << 16);
    let responder = async {
        let message1 = fed_core::transport::read_handshake_record::<MESSAGE_1_LEN>(&mut theirs)
            .await
            .unwrap();
        fed_core::pairing::computer_pairing_trial(&message1, std::sync::Arc::new(b.clone()))
            .unwrap()
            .unwrap()
            .finish()
            .unwrap()
            .send_message2(&mut theirs)
            .await
            .unwrap()
    };
    let (sender, mut receiver) = tokio::join!(
        async {
            fed_core::transport::initiate_computer_pairing(
                &mut ours,
                std::sync::Arc::new(a.clone()),
                b.public(),
            )
            .await
            .unwrap()
        },
        responder
    );
    let mut sender = sender;
    let oversized = 4 * CPAIR_HEADER_MAX;
    let mut record = (oversized as u32).to_le_bytes().to_vec();
    record.extend(std::iter::repeat_n(b'{', oversized));
    record.extend_from_slice(&0u32.to_le_bytes());
    sender.send_all(&mut ours, &record).await.unwrap();
    let mut frames = FrameReader::new();
    assert!(matches!(
        frames.next(&mut receiver, &mut theirs).await,
        Err(ReadEnd::Protocol)
    ));
    assert!(
        frames.peak <= 4 + CPAIR_HEADER_MAX + 4,
        "buffered {} bytes of a refused frame",
        frames.peak
    );
}

// ---- coverage: the relay grant path and the dialer's candidates ----

const RELAY_PIPE: &str = "01JTESTREAYZPJPE0000000000";

fn relay_ticket(
    relay: SocketAddr,
    side: fed_core::rdv::PipeSide,
    peer: PublicKey,
) -> crate::rdv_relay::RelayGrantTicket {
    use fed_core::rdv::{DecimalString, RelayGrant};
    crate::rdv_relay::relay_ticket_for_test(
        "account-a".into(),
        format!("ws://{relay}"),
        true,
        RelayGrant {
            of_seq: None,
            server_seq: DecimalString::new("1").unwrap(),
            pipe_id: RELAY_PIPE.into(),
            relay_url: format!("ws://{relay}/v1/pipe/{RELAY_PIPE}"),
            pipe_token: URL_SAFE_NO_PAD.encode(b"pipe-token"),
            side,
            peer: peer.to_hex(),
            issued_at_ms: DecimalString::new("1700000000000").unwrap(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        },
    )
}

/// A stand-in relay: both sides' setup (challenge, hello, ready) as rdv-wire
/// §7.2 frames them, then every data message is passed to the other side.
async fn stand_in_relay() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use fed_core::rdv::{canonical_json, DecimalString, RelayChallenge, RelayReady, ServerMessage};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{accept_async, tungstenite::Message};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut sides = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000000".into(),
                nonce: "55".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::from(4102444800000_u64),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let _hello = ws.next().await.unwrap().unwrap();
            sides.push(ws);
        }
        for ws in &mut sides {
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayReady(RelayReady {
                    server_seq: Some(DecimalString::from(2)),
                }))
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
        }
        let second = sides.pop().unwrap();
        let first = sides.pop().unwrap();
        let (mut first_tx, mut first_rx) = first.split();
        let (mut second_tx, mut second_rx) = second.split();
        let one = async {
            while let Some(Ok(message)) = first_rx.next().await {
                if message.is_binary() && second_tx.send(message).await.is_err() {
                    return;
                }
            }
        };
        let two = async {
            while let Some(Ok(message)) = second_rx.next().await {
                if message.is_binary() && first_tx.send(message).await.is_err() {
                    return;
                }
            }
        };
        tokio::join!(one, two);
    });
    (addr, task)
}

/// Two computers with no direct candidate pair through the relay: the
/// dialer asks for a pipe through its rendezvous control, the acceptor gets
/// the grant for its window's key, and the whole ceremony runs over it.
#[tokio::test]
async fn two_computers_pair_over_the_relay_grant_path() {
    let (a_keys, b_keys) = ordered_keys();
    let (key_a, key_b) = (a_keys.public(), b_keys.public());
    let (control, mut requests) = crate::rdv_relay::relay_control_channel();
    let a = Computer::with_relay(a_keys, &[(key_b, "Computer B")], 0xaa, Some(control)).await;
    let b = Computer::new(b_keys, &[(key_a, "Computer A")], 0xbb).await;
    let (relay, _relay) = stand_in_relay().await;
    let id_b = b.open(key_a).id;
    assert!(
        b.hub.admits_relay_grant(key_a),
        "a grant for the window's key is admitted"
    );
    assert!(!b
        .hub
        .admits_relay_grant(DeviceKeypair::generate().unwrap().public()));
    // The rendezvous: answer A's relay_open, and deliver B's copy.
    let hub_b = Arc::clone(&b.hub);
    let rendezvous = tokio::spawn(async move {
        let request = requests.recv().await.unwrap();
        assert_eq!(request.peer, key_b);
        hub_b.accept_relay_grant(
            relay_ticket(relay, fed_core::rdv::PipeSide::B, key_a),
            key_a,
        );
        let _ = request
            .response
            .send(Ok(relay_ticket(relay, fed_core::rdv::PipeSide::A, key_b)));
    });
    *a.hub.test_hooks.direct_candidates.lock().unwrap() = Some(Vec::new());
    a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    let id_a = a.open(key_b).id;
    let is_code = |state: &WatchState| matches!(state, WatchState::Code { .. });
    let code_a = a.wait_status(id_a, is_code).await;
    let code_b = b.wait_status(id_b, is_code).await;
    assert_eq!(
        serde_json::to_value(&code_a).unwrap()["code"],
        serde_json::to_value(&code_b).unwrap()["code"]
    );
    rendezvous.await.unwrap();
    confirm(&a, id_a, true).await;
    confirm(&b, id_b, true).await;
    for (computer, id) in [(&a, id_a), (&b, id_b)] {
        assert!(matches!(
            computer.wait_status(id, WatchState::is_terminal).await,
            WatchState::Paired { .. }
        ));
    }
    assert!(a.roster(key_b).is_some());
    assert!(b.roster(key_a).is_some());
}

fn candidate(
    kind: fed_core::rdv::CandidateKind,
    provenance: fed_core::rdv::CandidateProvenance,
    addr: Option<&str>,
    lifetime_ms: u64,
) -> fed_core::rdv::Candidate {
    use fed_core::rdv::DecimalString;
    let observed = now_ms();
    fed_core::rdv::Candidate {
        kind,
        provenance,
        addr: addr.map(str::to_string),
        generation: DecimalString::from(1),
        observed_at_ms: DecimalString::from(observed),
        expires_at_ms: DecimalString::from(observed + lifetime_ms),
    }
}

/// The dialer's candidates for an unpaired target: fresh ones only,
/// observed before self-reported, LAN left out (the target isn't verified),
/// and nothing when the store can't be read.
#[tokio::test]
async fn the_dialers_candidates_are_fresh_ordered_and_fail_empty() {
    use fed_core::rdv::{CandidateKind as Kind, CandidateProvenance as From};
    let (a, b) = pair().await;
    let minute = 60_000;
    a.store
        .rdv_upsert_candidates(
            b.key(),
            &[
                candidate(
                    Kind::Public,
                    From::SelfReported,
                    Some("9.9.9.9:4000"),
                    minute,
                ),
                candidate(Kind::Public, From::Observed, Some("8.8.8.8:4000"), minute),
                candidate(Kind::Public, From::Observed, Some("1.1.1.1:4000"), 0),
                candidate(Kind::Lan, From::Observed, Some("192.168.1.5:4000"), minute),
                candidate(Kind::Relay, From::Observed, None, minute),
            ],
        )
        .unwrap();
    let addrs: Vec<String> = crate::runtime::cpair_direct_candidates(&a.store, b.key(), now_ms())
        .into_iter()
        .map(|candidate| candidate.addr)
        .collect();
    assert_eq!(addrs, ["8.8.8.8:4000", "9.9.9.9:4000"]);
    let later = now_ms() + 2 * minute;
    assert!(crate::runtime::cpair_direct_candidates(&a.store, b.key(), later).is_empty());
    rusqlite::Connection::open(&a.store_path)
        .unwrap()
        .execute_batch("DROP TABLE rdv_candidates")
        .unwrap();
    assert!(crate::runtime::cpair_direct_candidates(&a.store, b.key(), now_ms()).is_empty());
}

// ---- store reads that publish a window's end stay off the async worker ----

/// The window timer publishes how a window ended from a store read that takes
/// SQLite's write lock (it sweeps expired windows). On the async worker that
/// read would stall every task sharing it while the store is busy. The park
/// holds the read until this test's task, on the same single-threaded runtime,
/// releases it, which it can only do if the read left the runtime thread. The
/// park's timeout is a hang guard for the failing case.
#[tokio::test]
async fn publishing_a_window_end_reads_the_store_off_the_async_worker() {
    let (a, b) = pair().await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let released_while_parked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = Arc::clone(&released_while_parked);
    *b.hub.test_hooks.window_end_read_park.lock().unwrap() = Some(Box::new(move || {
        let _ = entered_tx.send(());
        let released = release_rx.recv_timeout(Duration::from_secs(30)).is_ok();
        observed.store(released, Ordering::SeqCst);
    }));
    // Opened as if ten minutes ago, so its five-minute lifetime is over and
    // the window timer fires at once.
    *b.hub.test_hooks.now_ms.lock().unwrap() = Some(now_ms() - 600_000);
    let window = b.open(a.key());
    tokio::time::timeout(Duration::from_secs(30), entered_rx)
        .await
        .expect("the window timer publishes the end")
        .unwrap();
    let _ = release_tx.send(());
    b.wait_status(window.id, WatchState::is_terminal).await;
    assert!(
        released_while_parked.load(Ordering::SeqCst),
        "the window end was read on the async worker"
    );
}

// ---- a grant the store refuses ends the window for good ----

fn refuse_paired_device_write(
    computer: &Computer,
    refuse_window_failure: bool,
) -> (
    Arc<std::sync::atomic::AtomicBool>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    use rusqlite::hooks::{AuthAction, Authorization};

    let device_refused = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let window_refused = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let device = Arc::clone(&device_refused);
    let window = Arc::clone(&window_refused);
    computer
        .store
        .observe_sql_for_test(move |context| match context.action {
            AuthAction::Insert {
                table_name: "paired_devices",
            } => {
                device.store(true, Ordering::SeqCst);
                Authorization::Deny
            }
            // The grant has already rolled back; fail its separate window-end write.
            AuthAction::Update {
                table_name: "cpair_windows",
                ..
            } if refuse_window_failure
                && device.load(Ordering::SeqCst)
                && !window.swap(true, Ordering::SeqCst) =>
            {
                Authorization::Deny
            }
            _ => Authorization::Allow,
        })
        .unwrap();
    (device_refused, window_refused)
}

/// A local store refusal must not report that the remote device changed.
#[tokio::test]
async fn a_paired_device_write_refusal_fails_the_grant_as_interrupted() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    let (device_refused, _) = refuse_paired_device_write(&b, false);
    confirm(&a, id_a, true).await;
    confirm(&b, id_b, true).await;
    assert_eq!(
        b.wait_status(id_b, WatchState::is_terminal).await,
        failed("interrupted")
    );
    assert_eq!(b.window(id_b).state, CpairState::Failed);
    assert!(device_refused.load(Ordering::SeqCst));
    assert!(b.paired_devices().is_empty());
    assert_eq!(b.roster(a.key()), None);
}

/// When the store cannot record that refusal either, the attempt still owns
/// its window, and an owned window never goes back to waiting: its watchers
/// see the attempt fail.
#[tokio::test]
async fn an_unrecorded_device_write_refusal_still_ends_the_watch() {
    let (a, b) = pair().await;
    let (id_a, id_b) = to_code(&a, &b).await;
    // B answers first, so its grant starts only once A's answer arrives.
    confirm(&b, id_b, true).await;
    let mut watcher = b.hub.watch(id_b).unwrap().unwrap();
    let (device_refused, window_refused) = refuse_paired_device_write(&b, true);
    confirm(&a, id_a, true).await;
    let ended = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let state = watcher.borrow_and_update().clone();
            if state.is_terminal() {
                return state;
            }
            if watcher.changed().await.is_err() {
                return watcher.borrow().clone();
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("watcher stuck at {:?}", watcher.borrow().clone()));
    assert_eq!(ended, failed("interrupted"));
    assert!(
        device_refused.load(Ordering::SeqCst),
        "the device write was refused"
    );
    assert!(
        window_refused.load(Ordering::SeqCst),
        "the end write was refused"
    );
    assert!(b.paired_devices().is_empty());
    assert_eq!(b.roster(a.key()), None);
}
