// The dialer's two ways, the direct addresses and the relay beside them, the
// acceptor's wait for a hold that another connection has, and what the log says
// about ways that don't work. Included into `cpair_runtime::tests::relay`.

use super::*;
use crate::rdv_control::test_log::CapturedLog;
use crate::rdv_relay::{relay_control_channel, RelayControlReceiver};
use crate::runtime::stand_in_relay::{relay_ticket, signing, stand_in_relay};
use fed_core::rdv::PipeSide;
use futures_util::FutureExt as _;

const HANG_GUARD: Duration = Duration::from_secs(30);
const CONNECTED: &str = "connected to the other computer for a computer pairing";
const RELAY_FAILED_DIALER: &str = "the relay did not connect a computer pairing";
const RELAY_FAILED_ACCEPTOR: &str = "the relay connection of a computer pairing failed";
const DIRECT_FAILED: &str = "none of the direct addresses worked";

/// A (the dialer) with a relay control that the test answers, and B.
async fn pair_with_relay() -> (Computer, Computer, RelayControlReceiver) {
    let (a, b) = ordered_keys();
    let (key_a, key_b) = (a.public(), b.public());
    let (control, requests) = relay_control_channel();
    let a = Computer::with_relay(a, &[(key_b, "Computer B")], 0xaa, Some(control)).await;
    let b = Computer::new(b, &[(key_a, "Computer A")], 0xbb).await;
    (a, b, requests)
}

/// Addresses that accept a connection and never answer.
async fn silent_addresses(count: usize) -> Vec<String> {
    let mut addresses = Vec::new();
    for _ in 0..count {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addresses.push(listener.local_addr().unwrap().to_string());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
    }
    addresses
}

fn set_head_start(computer: &Computer, head_start: Duration) {
    *computer.hub.test_hooks.relay_head_start.lock().unwrap() = Some(head_start);
}

/// Open A's window with its real dial loop.
fn start_dialing(a: &Computer, target: PublicKey, addresses: Vec<String>) -> i64 {
    *a.hub.test_hooks.direct_candidates.lock().unwrap() = Some(addresses);
    a.hub.test_hooks.no_dial.store(false, Ordering::SeqCst);
    a.open(target).id
}

/// The account service grants A one pipe through a relay of its own, and B
/// gets its copy.
async fn grant_one_pipe(a: &Computer, b: &Computer, requests: &mut RelayControlReceiver) {
    let request = tokio::time::timeout(HANG_GUARD, requests.recv())
        .await
        .expect("the dialer asks for the relay")
        .unwrap();
    assert_eq!(request.peer, b.key());
    let (relay, _task) = stand_in_relay().await;
    b.hub
        .accept_relay_grant(relay_ticket(relay, PipeSide::B, a.key()), a.key());
    let _ = request
        .response
        .send(Ok(relay_ticket(relay, PipeSide::A, b.key())));
}

/// Both screens show the same code, both people say yes, and both sides pair.
async fn finish_pairing(a: &Computer, id_a: i64, b: &Computer, id_b: i64) {
    let is_code = |state: &WatchState| matches!(state, WatchState::Code { .. });
    let code_a = a.wait_status(id_a, is_code).await;
    let code_b = b.wait_status(id_b, is_code).await;
    assert_eq!(
        serde_json::to_value(&code_a).unwrap()["code"],
        serde_json::to_value(&code_b).unwrap()["code"]
    );
    confirm(a, id_a, true).await;
    confirm(b, id_b, true).await;
    for (computer, id) in [(a, id_a), (b, id_b)] {
        let ended = computer.wait_status(id, WatchState::is_terminal).await;
        assert!(matches!(ended, WatchState::Paired { .. }), "{ended:?}");
    }
    assert!(a.roster(b.key()).is_some());
    assert!(b.roster(a.key()).is_some());
}

async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(HANG_GUARD, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("still waiting until {what}"));
}

async fn hold_waits_settle_at(b: &Computer, count: isize) {
    until(&format!("{count} relay handshakes wait"), || {
        b.hub.test_hooks.hold_waits.load(Ordering::SeqCst) == count
    })
    .await;
}

fn lines(log: &CapturedLog, sentence: &str) -> Vec<String> {
    log.text()
        .lines()
        .filter(|line| line.contains(sentence))
        .map(str::to_owned)
        .collect()
}

/// A direct connection that has B's hold and goes no further, as if message 2
/// never reached the dialer.
async fn hold_directly(a: &Computer, b: &Computer) -> TcpStream {
    let mut direct = TcpStream::connect(b.addr).await.unwrap();
    send_record(&mut direct, &recorded_message_1(&a.keypair, b.key()).await).await;
    let mut message2 = [0; 4 + MESSAGE_2_LEN];
    direct.read_exact(&mut message2).await.unwrap();
    direct
}

/// A dialer's handshake with B in a pipe of its own.
async fn handshake_over_relay(
    a: &Computer,
    b: &Computer,
) -> tokio::task::JoinHandle<Result<(RelayCarrier, NoiseSession), TransportError>> {
    let (relay, _task) = stand_in_relay().await;
    b.hub
        .accept_relay_grant(relay_ticket(relay, PipeSide::B, a.key()), a.key());
    let (keypair, store, target) = (signing(&a.keypair), Arc::clone(&a.store), b.key());
    tokio::spawn(async move {
        let ticket = relay_ticket(relay, PipeSide::A, target);
        let mut pipe = shared_pipe(&keypair, target, &ticket, &store, HANG_GUARD)
            .await
            .unwrap();
        let noise =
            fed_core::transport::initiate_computer_pairing(&mut pipe, keypair, target).await?;
        Ok((pipe, noise))
    })
}

/// B closed the pipe without a byte: anything it had sent would read as a
/// handshake record.
async fn assert_closed_unanswered(
    handshake: tokio::task::JoinHandle<Result<(RelayCarrier, NoiseSession), TransportError>>,
) {
    let ended = tokio::time::timeout(HANG_GUARD, handshake)
        .await
        .unwrap()
        .unwrap();
    match ended {
        Ok(_) => panic!("the waiting handshake was answered"),
        Err(TransportError::Io(_) | TransportError::WsClosed { .. }) => {}
        Err(error) => panic!("not a silent close: {error}"),
    }
}

/// Four direct addresses that never answer take 20 s one after the other. The
/// relay is asked for after 2 s, and again every 10 s at most.
#[tokio::test]
async fn the_relay_is_asked_for_beside_silent_direct_addresses() {
    let (a, b, mut requests) = pair_with_relay().await;
    let addresses = silent_addresses(4).await;
    tokio::time::pause();
    let started = Instant::now();
    start_dialing(&a, b.key(), addresses);
    let request = tokio::time::timeout(HANG_GUARD, requests.recv())
        .await
        .unwrap()
        .unwrap();
    let first = started.elapsed();
    assert!(
        first >= RELAY_HEAD_START && first < Duration::from_millis(2_500),
        "asked after {first:?}"
    );
    let _ = request.response.send(Err(RelayControlError::Disconnected));
    let request = tokio::time::timeout(HANG_GUARD, requests.recv())
        .await
        .unwrap()
        .unwrap();
    let second = started.elapsed() - first;
    assert!(
        second >= RELAY_RETRY && second < RELAY_RETRY + Duration::from_millis(500),
        "asked again after {second:?}"
    );
    drop(request);
}

/// Without a direct address there is nothing to wait for.
#[tokio::test]
async fn without_direct_addresses_the_relay_is_asked_for_at_once() {
    let (a, b, mut requests) = pair_with_relay().await;
    tokio::time::pause();
    let started = Instant::now();
    start_dialing(&a, b.key(), Vec::new());
    let request = tokio::time::timeout(HANG_GUARD, requests.recv()).await;
    assert!(request.unwrap().is_some());
    assert!(started.elapsed() < Duration::from_millis(500));
}

/// The relay's head start for the direct addresses is long here, so that a slow
/// test machine can't use it up.
#[tokio::test]
async fn a_direct_address_that_works_wins_without_a_relay_request() {
    let log = CapturedLog::up_to(tracing::Level::INFO);
    let _logging = log.start();
    let (a, b, mut requests) = pair_with_relay().await;
    set_head_start(&a, Duration::from_secs(600));
    let id_b = b.open(a.key()).id;
    let id_a = start_dialing(&a, b.key(), vec![b.addr.to_string()]);
    finish_pairing(&a, id_a, &b, id_b).await;
    assert!(
        requests.recv().now_or_never().is_none(),
        "the relay was asked for"
    );
    let connected = lines(&log, CONNECTED);
    assert_eq!(connected.len(), 2, "{connected:?}");
    assert!(connected.iter().all(|line| line.contains("via=direct")));
}

#[tokio::test]
async fn the_relay_wins_while_a_direct_handshake_hangs() {
    let log = CapturedLog::up_to(tracing::Level::INFO);
    let _logging = log.start();
    let (a, b, mut requests) = pair_with_relay().await;
    set_head_start(&a, Duration::from_millis(50));
    let id_b = b.open(a.key()).id;
    let id_a = start_dialing(&a, b.key(), silent_addresses(2).await);
    grant_one_pipe(&a, &b, &mut requests).await;
    finish_pairing(&a, id_a, &b, id_b).await;
    let connected = lines(&log, CONNECTED);
    assert_eq!(connected.len(), 2, "{connected:?}");
    assert!(connected.iter().all(|line| line.contains("via=relay")));
    // Nobody waited for the direct addresses, so they didn't fail.
    assert!(lines(&log, DIRECT_FAILED).is_empty());
    assert!(lines(&log, RELAY_FAILED_DIALER).is_empty());
    assert!(lines(&log, RELAY_FAILED_ACCEPTOR).is_empty());
}

/// A direct connection got B's hold, but its message 2 never came back. The
/// relay's handshake waits until that connection is gone and then pairs, with
/// the same request.
#[tokio::test]
async fn the_relay_wins_after_a_direct_connection_that_had_the_hold() {
    let (a, b, mut requests) = pair_with_relay().await;
    let id_b = b.open(a.key()).id;
    let stranger = DeviceKeypair::generate().unwrap();
    for (from, expected) in [(&stranger, false), (&*a.keypair, true)] {
        let (relay, _task) = stand_in_relay().await;
        b.hub
            .accept_relay_grant(relay_ticket(relay, PipeSide::B, a.key()), a.key());
        let ticket = relay_ticket(relay, PipeSide::A, b.key());
        let mut pipe = shared_pipe(&signing(&a.keypair), b.key(), &ticket, &a.store, HANG_GUARD)
            .await
            .unwrap();
        let message = recorded_ik_message_1(from, b.key(), true).await;
        send_record(&mut pipe, &message).await;
        let mut byte = [0; 1];
        match tokio::time::timeout(HANG_GUARD, pipe.read(&mut byte))
            .await
            .unwrap()
        {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
            reply => panic!("expected a silent close, got {reply:?}"),
        }
        assert_eq!(
            b.status(id_b),
            WatchState::WaitingForDevice {
                peer_still_paired: expected
            }
        );
    }
    let direct = hold_directly(&a, &b).await;
    b.wait_status(id_b, |state| *state == WatchState::Connecting)
        .await;
    let id_a = start_dialing(&a, b.key(), Vec::new());
    a.wait_status(id_a, |state| matches!(state, WatchState::Dialing { .. }))
        .await;
    let mut stale_session = TcpStream::connect(a.addr).await.unwrap();
    let message = recorded_ik_message_1(&b.keypair, a.key(), true).await;
    send_record(&mut stale_session, &message).await;
    assert_eq!(
        read_to_close(&mut stale_session, HANG_GUARD).await,
        Some(vec![])
    );
    assert_eq!(
        a.status(id_a),
        WatchState::Dialing {
            peer_still_paired: true
        }
    );
    grant_one_pipe(&a, &b, &mut requests).await;
    hold_waits_settle_at(&b, 1).await;
    assert_eq!(b.window(id_b).state, CpairState::Held);
    drop(direct);
    let code = a
        .wait_status(id_a, |state| matches!(state, WatchState::Code { .. }))
        .await;
    assert!(serde_json::to_value(code)
        .unwrap()
        .get("peer_still_paired")
        .is_none());
    finish_pairing(&a, id_a, &b, id_b).await;
    assert!(requests.recv().now_or_never().is_none());
}

/// Once the direct way owns the window, the relay's handshake stops waiting,
/// and the owner goes on undisturbed.
#[tokio::test]
async fn a_waiting_relay_handshake_ends_when_another_connection_takes_the_window() {
    let (a, b) = pair().await;
    let id = b.open(a.key()).id;
    let mut direct = ScriptedDialer::connect(&a.keypair, b.addr, b.key())
        .await
        .unwrap();
    let over_relay = handshake_over_relay(&a, &b).await;
    hold_waits_settle_at(&b, 1).await;
    let (nonce, machine_id) = ([0x07; 32], [0xaa; 16]);
    direct
        .send(CpairFrame::Commit {
            commit: commitment(&direct.noise.handshake_hash(), &nonce, &machine_id),
        })
        .await;
    assert!(matches!(
        direct.recv().await,
        Some(CpairFrame::Nonce { .. })
    ));
    assert_closed_unanswered(over_relay).await;
    direct.send(CpairFrame::Reveal { nonce, machine_id }).await;
    b.wait_status(id, |state| matches!(state, WatchState::Code { .. }))
        .await;
    assert_eq!(b.window(id).state, CpairState::Consumed);
}

#[tokio::test]
async fn a_waiting_relay_handshake_ends_with_its_window() {
    let (a, b) = pair().await;
    let id = b.open(a.key()).id;
    let _direct = hold_directly(&a, &b).await;
    let over_relay = handshake_over_relay(&a, &b).await;
    hold_waits_settle_at(&b, 1).await;
    assert_eq!(b.hub.cancel(id), Ok(Some(true)));
    assert_closed_unanswered(over_relay).await;
    hold_waits_settle_at(&b, 0).await;
}

#[tokio::test]
async fn a_newer_relay_grant_replaces_the_one_that_waits() {
    let (a, b) = pair().await;
    b.open(a.key());
    let direct = hold_directly(&a, &b).await;
    let older = handshake_over_relay(&a, &b).await;
    hold_waits_settle_at(&b, 1).await;
    let newer = handshake_over_relay(&a, &b).await;
    assert_closed_unanswered(older).await;
    hold_waits_settle_at(&b, 1).await;
    drop(direct);
    let answered = tokio::time::timeout(HANG_GUARD, newer)
        .await
        .unwrap()
        .unwrap();
    assert!(answered.is_ok(), "the newer handshake got the hold");
}

/// A hold that never ends lets the relay's handshake go at its own deadline,
/// and the log says why.
#[tokio::test]
async fn a_relay_handshake_waits_no_longer_than_its_deadline() {
    let log = CapturedLog::up_to(tracing::Level::INFO);
    let _logging = log.start();
    let (a, b) = pair().await;
    b.open(a.key());
    let held = b
        .store
        .cpair_hold(b.key(), a.key(), "another connection", now_ms(), 60_000)
        .unwrap();
    assert!(held.is_some());
    shorten_hold(&b.hub, Duration::from_millis(600));
    let over_relay = handshake_over_relay(&a, &b).await;
    assert_closed_unanswered(over_relay).await;
    until("the log names the hold", || {
        lines(&log, RELAY_FAILED_ACCEPTOR).len() == 1
    })
    .await;
    assert!(lines(&log, RELAY_FAILED_ACCEPTOR)[0].contains("reason=window_held"));
}

/// The dialer asks again every ten seconds, and the log has each reason once.
#[tokio::test]
async fn the_dialer_logs_each_reason_once_per_window() {
    let log = CapturedLog::up_to(tracing::Level::INFO);
    let _logging = log.start();
    let (a, b, mut requests) = pair_with_relay().await;
    let addresses = silent_addresses(3).await;
    tokio::time::pause();
    start_dialing(&a, b.key(), addresses.clone());
    let refused = |code: &str, message: &str| {
        Some(RelayControlError::Refused {
            code: code.into(),
            message: message.into(),
            retry_after_ms: None,
        })
    };
    let answers = [
        refused("rate_limited", "too many requests, wait 7 seconds"),
        refused("rate_limited", "too many requests, wait 3 seconds"),
        refused("target_offline", "wss://relay.example/v1/pipe is offline"),
        refused("target_offline", "wss://relay.example/v1/pipe is offline"),
        // No answer at all.
        None,
        refused("rate_limited", "too many requests, wait 9 seconds"),
    ];
    for answer in answers {
        let request = tokio::time::timeout(HANG_GUARD, requests.recv())
            .await
            .unwrap()
            .unwrap();
        match answer {
            Some(error) => {
                let _ = request.response.send(Err(error));
            }
            None => {
                let mut response = request.response;
                tokio::time::timeout(HANG_GUARD, response.closed())
                    .await
                    .expect("the dialer gives up");
            }
        }
    }
    // One more request shows that the last answer was handled.
    let last = tokio::time::timeout(HANG_GUARD, requests.recv()).await;
    assert!(last.unwrap().is_some());

    let relay = lines(&log, RELAY_FAILED_DIALER);
    assert_eq!(relay.len(), 3, "{relay:#?}");
    assert!(relay[0].starts_with("INFO runtime: "));
    assert!(relay[0].contains("reason=refused_by_service code=rate_limited"));
    assert!(relay[0].contains("detail=\"too many requests, wait 7 seconds\""));
    assert!(relay[1].contains("code=target_offline detail=\"(hidden) is offline\""));
    assert!(relay[2].contains("reason=no_grant_in_time"));
    let direct = lines(&log, DIRECT_FAILED);
    assert_eq!(direct.len(), 1, "{direct:?}");
    assert!(direct[0].contains("count=3"));
    let text = log.text();
    for secret in addresses.iter().chain([&b.key().to_hex()]) {
        assert!(!text.contains(secret.as_str()), "{secret} is in the log");
    }

    // Another window starts anew.
    start_dialing(&a, b.key(), Vec::new());
    let request = loop {
        let request = tokio::time::timeout(HANG_GUARD, requests.recv())
            .await
            .unwrap()
            .unwrap();
        if !request.response.is_closed() {
            break request;
        }
    };
    let _ = request
        .response
        .send(Err(refused("rate_limited", "too many requests").unwrap()));
    until("the new window's log has the reason", || {
        lines(&log, RELAY_FAILED_DIALER).len() == 4
    })
    .await;
}

/// B's side of grants that lead nowhere: one line per reason, and none while
/// another connection has the window, because the dialer then dropped the pipe
/// on purpose.
#[tokio::test]
async fn the_acceptor_logs_each_reason_once_per_window() {
    let log = CapturedLog::up_to(tracing::Level::INFO);
    let _logging = log.start();
    let (a, b) = pair().await;
    b.open(a.key());
    // A port that nobody listens on.
    let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nowhere = gone.local_addr().unwrap();
    drop(gone);
    let fail_once = || async {
        let before = b.hub.tasks.len();
        let ticket = relay_ticket(nowhere, PipeSide::B, a.key());
        b.hub.accept_relay_grant(ticket, a.key());
        until("the grant is done", || b.hub.tasks.len() == before).await;
    };
    let logged = || lines(&log, RELAY_FAILED_ACCEPTOR);

    let direct = hold_directly(&a, &b).await;
    until("the held session runs", || b.hub.tasks.len() == 2).await;
    fail_once().await;
    assert!(logged().is_empty(), "{:?}", logged());
    drop(direct);
    until("the hold is released", || b.hub.tasks.len() == 1).await;

    fail_once().await;
    fail_once().await;
    assert_eq!(logged().len(), 1, "{:?}", logged());
    assert!(logged()[0].starts_with("INFO runtime: "));
    assert!(logged()[0].contains("reason=relay_connection_failed"));

    // The dialer comes into the pipe and leaves again.
    let (relay, _task) = stand_in_relay().await;
    b.hub
        .accept_relay_grant(relay_ticket(relay, PipeSide::B, a.key()), a.key());
    let ticket = relay_ticket(relay, PipeSide::A, b.key());
    let keypair = signing(&a.keypair);
    let pipe = shared_pipe(&keypair, b.key(), &ticket, &a.store, HANG_GUARD).await;
    drop(pipe.unwrap());
    until("the log has the new reason", || logged().len() == 2).await;
    assert!(logged()[1].contains("reason=other_computer_left"));
    let text = log.text();
    let secrets = [
        nowhere.to_string(),
        relay.to_string(),
        "/v1/pipe/".to_string(),
        ticket.grant().pipe_token.clone(),
        a.key().to_hex(),
    ];
    for secret in secrets {
        assert!(!text.contains(&secret), "{secret} is in the log");
    }
}

/// The service's text goes to the log without what may not be there.
#[test]
fn service_text_is_cleaned_for_the_log() {
    assert_eq!(
        loggable_text("too many requests; wait 7 s."),
        "too many requests; wait 7 s."
    );
    let token = "aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRva2Vu";
    for secret in [
        "wss://relay/v1/pipe",
        "relay.example.com",
        "192.0.2.7:4000,",
        "[2001:db8::1]:443",
        "::1",
        token,
    ] {
        assert_eq!(
            loggable_text(&format!("no {secret}\nhere")),
            "no (hidden) here"
        );
    }
    assert_eq!(loggable_text(&"word ".repeat(100)).chars().count(), 200);
    assert_eq!(loggable_code("rate_limited"), "rate_limited");
    assert_eq!(loggable_code("Not a code"), "unrecognized");
    let unreachable = RelayDialError::WebSocket("connect: ws://192.0.2.7/v1/pipe/x".into());
    assert_eq!(
        RelayFailure::from_dial(&unreachable),
        RelayFailure::because("relay_connection_failed")
    );
}
