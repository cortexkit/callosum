// Included into `rdv_relay::tests` as the `stage_stamps` submodule.
//
// The pipe-open stamp is a SQLite write that falls between the relay websocket
// opening and the PoP `relay_hello`, and the server allows that exchange only a
// few seconds. A slow store must not spend that window or hold up hello. The
// background writer must still persist stages before the terminal outcome.
use super::*;

/// How long the injected store stall holds the pipe-open stamp write.
const STAMP_STALL: Duration = Duration::from_secs(2);

struct StandInDial {
    client: DeviceKeypair,
    peer: DeviceKeypair,
    listener: TcpListener,
    ticket: RelayGrantTicket,
}

/// A relay attempt row and a listener for the stand-in relay. The row is
/// written before any fault hook is armed, because the hook also covers the
/// dial-start stamp that opening the row writes.
async fn tracked_dial(store: &Arc<FedStore>) -> StandInDial {
    let client = DeviceKeypair::generate().unwrap();
    let peer = DeviceKeypair::generate().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
    track_ticket(store, &mut ticket);
    StandInDial {
        client,
        peer,
        listener,
        ticket,
    }
}

/// Dials a stand-in relay that sends a challenge, times how long the dialer
/// takes to answer it with `relay_hello`, then completes relay_ready and Noise.
async fn dial_timing_relay_hello(
    store: &Arc<FedStore>,
    dial: StandInDial,
) -> (Duration, RelayDiagnostics) {
    let StandInDial {
        client,
        peer,
        listener,
        ticket,
    } = dial;
    let client_pub = client.public();
    let peer_pub = peer.public();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        let challenge = RelayChallenge {
            challenge_id: "01JCHALLENGE000000000000000".to_string(),
            nonce: "55".repeat(32),
            server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        };
        ws.send(Message::Text(
            canonical_json(&ServerMessage::RelayChallenge(challenge))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        let challenge_sent = std::time::Instant::now();
        let hello = ws.next().await.unwrap().unwrap();
        let hello_wait = challenge_sent.elapsed();
        let bytes = match hello {
            Message::Text(text) => text.to_string().into_bytes(),
            other => panic!("expected relay_hello text, got {other:?}"),
        };
        assert!(matches!(
            parse_client_message(&bytes).unwrap(),
            ClientMessage::RelayHello(_)
        ));
        ws.send(Message::Text(
            canonical_json(&ServerMessage::RelayReady(RelayReady {
                server_seq: Some(DecimalString::from(2)),
            }))
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
        let mut carrier = WsCarrier::new(ws);
        let pinned = [client_pub];
        let _noise = respond(&mut carrier, std::sync::Arc::new(peer.clone()), &pinned)
            .await
            .unwrap();
        hello_wait
    });

    let mut diagnostics = RelayDiagnostics::new(Some(store), &ticket, CancellationToken::new());
    let dialed = connect_relay_granted(
        &Arc::new(client),
        peer_pub,
        &ticket,
        RelayNoiseRole::Initiator,
        &diagnostics,
        None,
    )
    .await;
    assert!(dialed.is_ok(), "relay dial failed: {:?}", dialed.err());
    diagnostics.finish(Some(RelayAttemptOutcome::Success));
    (server.await.unwrap(), diagnostics)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_pipe_open_stamp_does_not_delay_relay_hello() {
    let (dir, store) = attempt_store();
    let dial = tracked_dial(&store).await;
    // The first stage write is the pipe-open stamp. The callback blocks its
    // thread as a contended store lock would, and the write then fails, so
    // only the relay-ready stamp lands.
    store
        .fault_hooks()
        .arm_callback(crate::store::FaultPoint::RdvRelayAttemptWrite, || {
            std::thread::sleep(STAMP_STALL)
        });

    let (hello_wait, diagnostics) = dial_timing_relay_hello(&store, dial).await;
    diagnostics.join().await;

    println!(
        "relay_hello followed relay_challenge after {hello_wait:?} with a {STAMP_STALL:?} stamp stall"
    );
    assert!(
        hello_wait < STAMP_STALL / 2,
        "relay_hello waited {hello_wait:?} behind a {STAMP_STALL:?} pipe-open stamp write"
    );
    let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
    assert_eq!(
        row.local_pipe_open_at_ms, None,
        "the stalled write was failed"
    );
    assert!(row.local_relay_ready_at_ms.is_some());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_dial_hands_pipe_to_hello_while_stage_write_is_parked() {
    let (dir, store) = attempt_store();
    let dial = tracked_dial(&store).await;
    let (entered_tx, entered) = oneshot::channel();
    let (release, parked) = std::sync::mpsc::channel();
    store
        .fault_hooks()
        .arm_callback(crate::store::FaultPoint::RdvRelayAttemptWrite, move || {
            let _ = entered_tx.send(());
            let _ = parked.recv();
        });
    let dialing_store = Arc::clone(&store);
    let mut dialing =
        tokio::spawn(async move { dial_timing_relay_hello(&dialing_store, dial).await });
    tokio::time::timeout(Duration::from_secs(30), entered)
        .await
        .unwrap()
        .unwrap();
    let returned = tokio::time::timeout(Duration::from_secs(30), &mut dialing).await;
    release.send(()).unwrap();
    let (_, diagnostics) = returned
        .expect("the usable pipe waited for a parked diagnostic write")
        .unwrap();
    diagnostics.join().await;
    let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
    assert!(row.local_relay_ready_at_ms.is_some());
    assert_eq!(row.outcome.as_deref(), Some("success"));
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}
