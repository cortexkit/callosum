// Included into `rdv_control::tests` as the `session_protocol` submodule.
//
// How the control session sequences server frames, correlates signaling
// answers with the requests that caused them, and reacts to refusals: which
// frames it acts on, which it drops, and which end the session.
use super::*;

fn signed_frame(account_key: &AccountSigningKeyPair, payload: SignedPayload) -> Message {
    server_message_frame(&ServerMessage::Signed(
        SignedEnvelope::sign(payload, account_key)
            .unwrap()
            .to_raw()
            .unwrap(),
    ))
}

fn empty_snapshot(server_seq: u64) -> SignedPayload {
    SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(server_seq),
        devices: Vec::new(),
    })
}

fn candidate_update_refusal(server_seq: u64, code: &str, retry_after_ms: Option<u64>) -> Refusal {
    Refusal {
        server_seq: DecimalString::from(server_seq),
        of_type: "candidate_update".to_string(),
        of_seq: DecimalString::from(2),
        code: code.to_string(),
        message: "test refusal".to_string(),
        retry_after_ms: retry_after_ms.map(DecimalString::from),
    }
}

fn opener_waiter(
    pending: &mut PendingRelayGrants,
    seq: &str,
    peer: PublicKey,
) -> tokio::sync::oneshot::Receiver<Result<RelayGrantTicket, RelayControlError>> {
    let (response, receive) = tokio::sync::oneshot::channel();
    assert!(pending
        .insert(
            DecimalString::new(seq).unwrap(),
            RelayOpenRequest { peer, response },
        )
        .is_ok());
    receive
}

#[test]
fn seq_less_frame_before_the_barrier_leaves_sequencing_on() {
    let mut state = SessionState::new();
    // A signed payload without server_seq is processed, but it must not
    // switch gap and duplicate detection off for the rest of the session.
    assert_eq!(
        state.observe_server_frame(None, false, b"epoch-push"),
        CursorAction::Process
    );
    assert_eq!(state.server_cursor.expected_next, None);
    assert_eq!(
        state.observe_server_frame(Some(4), false, b"before-barrier"),
        CursorAction::Close,
        "a server_seq frame ahead of the barrier is never acted on"
    );
    assert_eq!(
        state.observe_server_frame(Some(4), true, b"barrier"),
        CursorAction::Process
    );
    assert_eq!(
        state.observe_server_frame(Some(6), false, b"gap"),
        CursorAction::Close,
        "a gap after the barrier must still close the session"
    );
}

#[test]
fn redelivered_snapshot_is_dropped_before_it_can_reset_the_cursor() {
    let mut state = SessionState::new();
    assert_eq!(
        state.observe_server_frame(Some(1), true, b"snapshot-1"),
        CursorAction::Process
    );
    assert_eq!(
        state.observe_server_frame(Some(2), false, b"frame-2"),
        CursorAction::Process
    );
    assert_eq!(
        state.observe_server_frame(Some(1), true, b"snapshot-1"),
        CursorAction::Drop,
        "a byte-identical redelivery is an exact duplicate, not a new barrier"
    );
    assert_eq!(state.server_cursor.expected_next, Some(3));
    assert_eq!(state.server_cursor.duplicate_count, 1);

    // A different snapshot is still authoritative at any server_seq.
    assert_eq!(
        state.observe_server_frame(Some(1), true, b"snapshot-1-changed"),
        CursorAction::Process
    );
    assert_eq!(state.server_cursor.expected_next, Some(2));
}

#[tokio::test]
async fn resync_required_after_the_barrier_keeps_the_session() {
    let (root, shared, runtime) = test_runtime("resync-after-barrier");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [41; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(empty_snapshot(1)).unwrap(),
    )
    .await
    .unwrap();

    let outcome = deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::json!({"type": "resync_required", "server_seq": "2"}),
    )
    .await;

    assert!(
        outcome.is_ok(),
        "the barrier snapshot already is the resync: {outcome:?}"
    );
    assert_eq!(state.server_cursor.expected_next, Some(3));
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn unanswered_connect_requests_back_off_and_an_answer_resets_them() {
    let local = DeviceKeypair::generate().unwrap().public();
    let peer = initiator_peers(local, 1)[0];
    let mut state = SessionState::new();
    state.set_authoritative_peer(peer, true);

    // First silence: retried as soon as the request expires.
    state.record_connect_request(peer, 1, "aa".repeat(16));
    tokio::time::advance(REQUEST_RETRY_TTL).await;
    state.expire_requested_into_retries(local);
    assert_eq!(state.connect_retry_due[&peer], Instant::now());

    // Second silence in a row: the retry waits.
    let _ = state.pop_connect_retry();
    state.record_connect_request(peer, 2, "bb".repeat(16));
    tokio::time::advance(REQUEST_RETRY_TTL).await;
    state.expire_requested_into_retries(local);
    assert_eq!(
        state.connect_retry_due[&peer],
        Instant::now() + REQUEST_RETRY_TTL,
        "a second unanswered request must wait before its retry"
    );

    // The delay doubles and stops at the cap.
    assert_eq!(unanswered_request_retry_delay(3), REQUEST_RETRY_TTL * 2);
    assert_eq!(
        unanswered_request_retry_delay(u32::MAX),
        UNANSWERED_REQUEST_BACKOFF_CAP
    );

    // A changed registry row (or an answer) withdraws the delayed retry so the
    // next request goes out at once, and restarts the ladder.
    state.forget_unanswered_requests(peer);
    assert!(!state.connect_retry_set.contains(&peer));
    assert!(state.connect_retries.is_empty());
    assert!(!state.unanswered_requests.contains_key(&peer));
}

#[tokio::test]
async fn connect_accepted_must_carry_the_outstanding_request_nonce() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, old_runtime) = test_runtime_with_peer("accept-nonce", Some((peer, true)));
    drop(old_runtime);
    let (mut peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [46; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    state.record_connect_request(peer, 1, "aa".repeat(16));
    // The wire shape the rendezvous sends: the accept echoes the requester's
    // nonce in a field named `offer_nonce`.
    let accepted = |server_seq: u64, addr: &str, nonce: String| {
        serde_json::json!({
            "type": "connect_accepted",
            "server_seq": server_seq.to_string(),
            "from": peer.to_hex(),
            "candidates": [registry_candidate(CandidateKind::Public, Some(addr), 2)],
            "offer_nonce": nonce,
            "issued_at_ms": "1",
        })
    };

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        accepted(2, "203.0.113.7:7841", "bb".repeat(16)),
    )
    .await
    .expect("the live worker's connect_accepted shape must parse");
    assert!(
        peers[0].drain_live_candidates_for_test().is_empty(),
        "an accept for another request must not replace the peer's candidates"
    );
    assert!(state.requested.contains_key(&peer));

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        accepted(3, "203.0.113.8:7841", "aa".repeat(16)),
    )
    .await
    .expect("the live worker's connect_accepted shape must parse");
    assert_eq!(
        peers[0].drain_live_candidates_for_test(),
        vec![vec![registry_candidate(
            CandidateKind::Public,
            Some("203.0.113.8:7841"),
            2
        )]],
        "an accept echoing the request's offer_nonce is applied"
    );
    assert!(state.requested.is_empty());

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn transient_candidate_update_refusal_resends_and_keeps_the_session() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [43; 32]);
    let (root, shared, runtime) = test_runtime("candidate-refusal-transient");
    let frames = vec![
        signed_frame(&account_key, empty_snapshot(1)),
        server_message_frame(&ServerMessage::Refusal(candidate_update_refusal(
            2,
            "rate_limited",
            Some(2_000),
        ))),
    ];
    let mut inner = ScriptedControlSocket::replay(frames);
    inner.close_when_drained = false;
    let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
    let socket = ObservingControlSocket {
        inner,
        sent: Arc::clone(&sent),
        pending_pong: false,
    };
    let (_candidate_sender, candidate_updates) =
        watch::channel(lan_candidate_set("192.168.4.2:7841"));
    let session = tokio::spawn({
        let shared = Arc::clone(&shared);
        let runtime = Arc::clone(&runtime);
        async move {
            let mut socket = socket;
            let mut candidate_updates = candidate_updates;
            let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
            let (credential, claims, config, challenge) =
                authenticated_session_inputs(&shared, &account_key);
            test_authenticated_control_session(
                &mut socket,
                &shared,
                &runtime,
                &config,
                &credential,
                &claims,
                challenge,
                runtime.begin_control_reconnect(),
                &mut relay_requests,
                &mut candidate_updates,
            )
            .await
        }
    });

    assert_eq!(wait_for_wire_candidate_updates(&sent, 1).await.len(), 1);
    // Move time in small steps so the frames are read whenever the store work
    // behind them finishes. The resend is due 2 s after the refusal; the
    // keepalive alone would wait six hours. The store work runs on the
    // blocking pool in real time, so the hang guard is real time too: a
    // bound on paused time would expire after a few milliseconds on a
    // loaded machine, before the store work had finished.
    let started = std::time::Instant::now();
    while snapshot_candidate_updates(&sent).len() < 2 {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "no candidate_update resend after the rate_limited refusal (session ended: {})",
            session.is_finished()
        );
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        advance_authenticated_session(Duration::from_millis(100)).await;
        std::thread::sleep(Duration::from_millis(1));
    }
    let updates = snapshot_candidate_updates(&sent);
    assert_eq!(lan_addrs(&updates[1]), vec!["192.168.4.2:7841"]);
    assert!(
        !session.is_finished(),
        "a rate_limited refusal must not end the session: {:?}",
        session.await
    );

    shared.shutdown.cancel();
    session.abort();
    let _ = session.await;
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn bad_request_candidate_update_refusal_still_ends_the_session() {
    let (root, shared, runtime) = test_runtime("candidate-refusal-bad-request");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [44; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    for (server_seq, code) in [(5, "internal"), (6, "rate_limited")] {
        deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(candidate_update_refusal(server_seq, code, None)),
        )
        .await
        .unwrap_or_else(|error| panic!("{code} must keep the session: {error:?}"));
        assert!(state.candidate_republish_at.is_some());
    }
    for (server_seq, code) in [(7, "bad_request"), (8, "rendezvous_unreachable")] {
        let outcome = deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(candidate_update_refusal(server_seq, code, None)),
        )
        .await;
        assert!(
            matches!(outcome, Err(ControlError::CandidateUpdateRefused(ref message)) if message.starts_with(code)),
            "{code} must end the session: {outcome:?}"
        );
    }
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn grant_without_of_seq_is_never_matched_to_a_pending_open() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut pending = PendingRelayGrants::new();
    let mut receive = opener_waiter(&mut pending, "7", peer);

    let unsolicited = pending.grant(make_relay_ticket(peer), None, |_| {});

    assert!(
        unsolicited.is_some(),
        "the target side's copy is redeemed as unsolicited"
    );
    assert!(matches!(
        receive.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    assert!(pending.by_seq.contains_key("7"));
}

#[tokio::test]
async fn relay_grant_for_previous_account_refuses_open_without_ending_control() {
    use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

    let (root, shared, runtime) = test_runtime("relay-grant-previous-account");
    let peer = initiator_peers(shared.keypair.public(), 1)[0];
    let account_key = AccountSigningKeyPair::from_seed("previous-key", [45; 32]);
    let new_account_key = AccountSigningKeyPair::from_seed("current-key", [46; 32]);
    let (_, _, mut config, challenge) = authenticated_session_inputs(&shared, &account_key);
    let credential = seed_control_test_credential(&root, &shared, &account_key, "previous-account");
    let claims =
        cortexkit_fed_client::renewal::decode_token_claims(&credential.device_token).unwrap();
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.relay_base_url = format!("ws://{}", relay_listener.local_addr().unwrap());
    config.allow_insecure_relay = true;

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let mut client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    let mut server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
    let (relay, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());

    let session = async {
        test_authenticated_control_session(
            &mut client,
            &shared,
            &runtime,
            &config,
            &credential,
            &claims,
            challenge,
            runtime.begin_control_reconnect(),
            &mut relay_requests,
            &mut candidate_updates,
        )
        .await
        .expect("account mismatch must not stop the control session");
    };
    let scenario = async {
        server
            .send(signed_frame(&account_key, empty_snapshot(1)))
            .await
            .unwrap();
        let (result, ()) = tokio::join!(relay.request_grant(peer), async {
            let of_seq = loop {
                let bytes = message_bytes(server.next().await.unwrap().unwrap()).unwrap();
                let message: Value = serde_json::from_slice(&bytes).unwrap();
                if message["type"] == "relay_open" {
                    break message["seq"].as_str().unwrap().to_owned();
                }
            };
            // The grant answers an open from the previous account's socket,
            // but arrives after the local credential has been replaced.
            seed_control_test_credential(&root, &shared, &new_account_key, "current-account");
            let mut grant = make_relay_ticket(peer).grant().clone();
            grant.server_seq = DecimalString::from(2);
            grant.of_seq = Some(of_seq);
            grant.relay_url = format!("{}/v1/pipe/{}", config.relay_base_url, grant.pipe_id);
            server
                .send(server_message_frame(&ServerMessage::RelayGrant(grant)))
                .await
                .unwrap();
        });
        assert_eq!(result.unwrap_err(), RelayControlError::AdmissionRefused);

        candidate_sender
            .send(lan_candidate_set("192.168.4.2:7841"))
            .unwrap();
        let bytes = message_bytes(server.next().await.unwrap().unwrap()).unwrap();
        let message: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            message["type"], "candidate_update",
            "the same socket must still send updates"
        );
        assert!(
            timeout(Duration::from_millis(100), relay_listener.accept())
                .await
                .is_err(),
            "a refused grant must not trigger a connection to the relay"
        );
        shared.shutdown.cancel();
    };
    timeout(Duration::from_secs(30), async {
        tokio::join!(session, scenario);
    })
    .await
    .expect("the waiter and the follow-up control update must complete");

    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn failed_receipt_capture_costs_only_its_own_relay_open() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let other = DeviceKeypair::generate().unwrap().public();
    let mut pending = PendingRelayGrants::new();
    let routed = opener_waiter(&mut pending, "7", peer);
    let mut untouched = opener_waiter(&mut pending, "8", other);

    let outcome = route_relay_grant(&mut pending, make_relay_ticket(peer), Some("7"), |_| {
        panic!("receipt capture failed");
    })
    .await;

    assert!(matches!(outcome, Err(ControlError::Protocol(_))));
    assert!(matches!(
        routed.await,
        Ok(Err(RelayControlError::Disconnected))
    ));
    assert!(
        matches!(
            untouched.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ),
        "another pending relay_open must survive a failed receipt write"
    );
    assert!(pending.by_seq.contains_key("8"));
}

#[test]
fn only_an_exact_rdv_v1_selection_negotiates_the_subprotocol() {
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    assert!(negotiated_rdv_subprotocol(Some(&HeaderValue::from_static(
        "rdv-v1"
    ))));
    for answer in ["rdv-v1, rdv-v2", "rdv-v2, rdv-v1", "rdv-v2", " rdv-v1", ""] {
        assert!(
            !negotiated_rdv_subprotocol(Some(&HeaderValue::from_str(answer).unwrap())),
            "{answer:?} is not a selection of exactly rdv-v1"
        );
    }
    assert!(!negotiated_rdv_subprotocol(None));
}

#[test]
fn control_connect_budgets_allow_a_slow_uplink() {
    assert!(
        CONTROL_CONNECT_TIMEOUT >= Duration::from_secs(10),
        "the control upgrade budget must tolerate a slow uplink"
    );
    assert!(CONTROL_CHALLENGE_TIMEOUT >= Duration::from_secs(5));
    assert!(CONTROL_CHALLENGE_TIMEOUT < CONTROL_CONNECT_TIMEOUT);
}

#[test]
fn device_joined_without_join_event_id_is_refused_at_parse() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut payload = serde_json::to_value(SignedPayload::DeviceJoined(DeviceJoined {
        server_seq: DecimalString::from(3),
        device: registry_row(peer, Vec::new()),
        issued_at_ms: DecimalString::from(1),
        join_event_id: "01J4K9P5M7Q8R2S3T4V6W1X0YZ".to_string(),
    }))
    .unwrap();
    assert!(fed_core::rdv::message::parse_signed_payload_value(payload.clone()).is_ok());
    payload.as_object_mut().unwrap().remove("join_event_id");
    assert!(
        fed_core::rdv::message::parse_signed_payload_value(payload).is_err(),
        "a device_joined without join_event_id must be refused"
    );
}

#[tokio::test]
async fn capabilities_update_stops_at_shutdown() {
    // A server that accepts and never answers keeps the request waiting for
    // its full timeout unless shutdown ends it.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        sleep(CAPABILITIES_UPDATE_TIMEOUT * 2).await;
        drop(socket);
    });
    let shutdown = CancellationToken::new();
    let mut state = SessionState::new();
    let request = maybe_announce_capabilities(
        &mut state,
        &[],
        &format!("ws://{address}/v1/ws"),
        "device-token-test",
        &shutdown,
    )
    .expect("missing fed-serve must schedule a PUT");
    sleep(Duration::from_millis(200)).await;
    shutdown.cancel();

    timeout(Duration::from_secs(30), request)
        .await
        .expect("the capabilities request must end at shutdown, not at its timeout")
        .unwrap();
    server.abort();
}

#[tokio::test]
async fn closed_candidate_producer_keeps_the_session_and_reports_health() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [45; 32]);
    let (root, shared, runtime) = test_runtime("candidate-producer-closed");
    let other = DeviceKeypair::generate().unwrap().public();
    let mut socket = ScriptedControlSocket::replay(vec![
        signed_frame(&account_key, empty_snapshot(1)),
        server_message_frame(&signed_tombstone_at_seq(&account_key, other, 2)),
    ]);
    socket.close_when_drained = false;
    let (candidate_sender, candidate_updates) = watch::channel(CandidateSet::empty());
    drop(candidate_sender);
    let session = tokio::spawn({
        let shared = Arc::clone(&shared);
        let runtime = Arc::clone(&runtime);
        async move {
            let mut socket = socket;
            let mut candidate_updates = candidate_updates;
            let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
            let (credential, claims, config, challenge) =
                authenticated_session_inputs(&shared, &account_key);
            test_authenticated_control_session(
                &mut socket,
                &shared,
                &runtime,
                &config,
                &credential,
                &claims,
                challenge,
                runtime.begin_control_reconnect(),
                &mut relay_requests,
                &mut candidate_updates,
            )
            .await
        }
    });

    timeout(Duration::from_secs(30), async {
        while !shared.store.rdv_is_tombstoned(other).unwrap() && !session.is_finished() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the session must keep reading frames");
    sleep(Duration::from_millis(200)).await;
    assert!(
        !session.is_finished(),
        "a dead advertiser must not end the control session: {:?}",
        session.await
    );
    let health = shared.health.snapshot();
    assert_eq!(health["rendezvous"], "connected");
    assert_eq!(health["candidate_publication"], "cannot_enumerate");

    shared.shutdown.cancel();
    session.abort();
    let _ = session.await;
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// Feeds one WebSocket frame through the session's frame handler, as the
/// control loop does, with a fixed test credential.
async fn process_frame(
    runtime: &Arc<RendezvousRuntime>,
    shared: &Arc<Shared>,
    account_key: &AccountSigningKeyPair,
    state: &mut SessionState,
    message: Message,
) -> Result<bool, ControlError> {
    let (credential, claims, config, _) = authenticated_session_inputs(shared, account_key);
    let context = ControlSessionContext {
        shared,
        runtime,
        config: &config,
        credential: &credential,
        claims: &claims,
    };
    let mut sink = RecordingSink::default();
    let mut liveness = ControlSocketLiveness::new();
    process_control_message(
        &mut sink,
        context,
        state,
        &mut PendingRelayGrants::new(),
        &mut liveness,
        Some(Ok::<_, Infallible>(message)),
    )
    .await
}

fn pong_frames() -> Vec<Message> {
    vec![
        Message::Text("pong".into()),
        Message::Text(r#"{"type":"pong"}"#.into()),
        Message::Pong(Vec::new().into()),
    ]
}

#[tokio::test]
async fn pong_is_never_sequenced_before_or_after_the_barrier() {
    let (root, shared, runtime) = test_runtime("pong-unsequenced");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [47; 32]);
    let other = DeviceKeypair::generate().unwrap().public();
    let mut state = SessionState::new();

    for pong in pong_frames() {
        let outcome = process_frame(&runtime, &shared, &account_key, &mut state, pong).await;
        assert!(
            matches!(outcome, Ok(true)),
            "a pong before the barrier must keep the session: {outcome:?}"
        );
    }
    assert_eq!(state.server_cursor.expected_next, None);
    assert!(state.server_cursor.seen.is_empty());

    let barrier = signed_frame(&account_key, empty_snapshot(1));
    assert!(matches!(
        process_frame(&runtime, &shared, &account_key, &mut state, barrier).await,
        Ok(true)
    ));
    for pong in pong_frames() {
        let outcome = process_frame(&runtime, &shared, &account_key, &mut state, pong).await;
        assert!(
            matches!(outcome, Ok(true)),
            "a pong between sequenced frames must keep the session: {outcome:?}"
        );
    }
    assert_eq!(
        state.server_cursor.expected_next,
        Some(2),
        "a pong consumes no cursor slot"
    );
    assert_eq!(state.server_cursor.seen.len(), 1);

    let tombstone = server_message_frame(&signed_tombstone_at_seq(&account_key, other, 2));
    assert!(matches!(
        process_frame(&runtime, &shared, &account_key, &mut state, tombstone).await,
        Ok(true)
    ));
    assert!(shared.store.rdv_is_tombstoned(other).unwrap());
    assert_eq!(state.server_cursor.expected_next, Some(3));

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// The service sends a notice again on every new session until its receipt
/// arrives. So one that this version can't read must not end the session, or the
/// device would never stay connected again.
#[tokio::test]
async fn a_notice_that_cannot_be_read_is_dropped_and_the_session_continues() {
    const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let log_mark = install_test_logger();
    let (root, shared, runtime) = test_runtime("unreadable-notice");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [48; 32]);
    let other = DeviceKeypair::generate().unwrap().public();
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    let mut payloads = vec![serde_json::to_value(empty_snapshot(1)).unwrap()];
    let resolved = |kind: &str, id: &str, state: &str, notice_id: &str| {
        serde_json::json!({"type": kind, "notice_id": notice_id, "server_seq": "2", id: ID,
            "state": state, "state_version": "1"})
    };
    for (n, (kind, id, readable_state)) in [
        ("device_approval", "enrollment_id", "active"),
        ("device_removal", "removal_id", "removed"),
        ("device_merge", "merge_id", "merged"),
        ("account_deletion", "deletion_id", "cancelled"),
    ]
    .into_iter()
    .enumerate()
    {
        let notice_id = format!("01ARZ3NDEKTSV4RRFFQ69G5F{n}V");
        let kind_resolved = format!("{kind}_resolved");
        let readable = resolved(&kind_resolved, id, readable_state, &notice_id);
        parse_control_signed_payload(readable.clone()).expect("the notice as it is today");
        let mut with_new_member = readable;
        with_new_member["new_member"] = true.into();
        payloads.push(with_new_member.clone());
        // Its replay on a later session, and a state that isn't known yet.
        payloads.push(with_new_member);
        payloads.push(resolved(&kind_resolved, id, "new_state", &notice_id));
        payloads.push(serde_json::json!({"type": format!("{kind}_pending"),
            "notice_id": notice_id, "server_seq": "2"}));
    }
    for (seq, mut payload) in (1..).zip(payloads) {
        payload["server_seq"] = seq.to_string().into();
        let outcome = deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            payload.clone(),
        )
        .await;
        assert!(outcome.is_ok(), "{payload}: {outcome:?}");
        assert_eq!(state.server_cursor.expected_next, Some(seq + 1));
    }
    assert!(sink.sent.is_empty(), "no receipt for a notice nobody saw");

    let next = state.server_cursor.expected_next.unwrap();
    let tombstone = |seq| match signed_tombstone_at_seq(&account_key, other, seq) {
        ServerMessage::Signed(raw) => serde_json::to_value(raw.payload).unwrap(),
        _ => unreachable!("signed_tombstone_at_seq builds a signed frame"),
    };
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        tombstone(next),
    )
    .await
    .expect("the next frame is processed");
    assert!(shared.store.rdv_is_tombstoned(other).unwrap());

    // What decides access still ends the session if it can't be read.
    let mut unreadable = tombstone(next + 1);
    unreadable["new_member"] = true.into();
    let outcome = deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        unreadable,
    )
    .await;
    assert!(
        matches!(outcome, Err(ControlError::SignedPayloadParse(_))),
        "{outcome:?}"
    );

    let warnings = test_log_since(log_mark)
        .into_iter()
        .filter(|line| line.contains("dropping a notice from the account service"))
        .count();
    assert_eq!(warnings, 8, "one for each notice and type, however often it comes");

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn backlog_device_joined_without_join_event_id_is_dropped_and_the_session_continues() {
    let log_mark = install_test_logger();
    let (root, shared, runtime) = test_runtime("joined-without-event-id");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [48; 32]);
    let joined_device = DeviceKeypair::generate().unwrap().public();
    let other = DeviceKeypair::generate().unwrap().public();
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(empty_snapshot(1)).unwrap(),
    )
    .await
    .unwrap();

    // A notice stored before join_event_id existed, replayed verbatim, twice.
    for server_seq in [2, 3] {
        let mut joined = serde_json::to_value(SignedPayload::DeviceJoined(DeviceJoined {
            server_seq: DecimalString::from(server_seq),
            device: registry_row(joined_device, Vec::new()),
            issued_at_ms: DecimalString::from(1),
            join_event_id: String::new(),
        }))
        .unwrap();
        joined.as_object_mut().unwrap().remove("join_event_id");
        let outcome = deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            joined,
        )
        .await;
        assert!(
            outcome.is_ok(),
            "a device_joined without join_event_id must not end the session: {outcome:?}"
        );
    }
    assert!(
        shared.store.rdv_join_notices().unwrap().is_empty(),
        "a notice without an id is neither stored nor acknowledged"
    );
    assert!(sink.sent.is_empty(), "nothing is acknowledged for it");

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(match signed_tombstone_at_seq(&account_key, other, 4) {
            ServerMessage::Signed(raw) => raw.payload,
            _ => unreachable!("signed_tombstone_at_seq builds a signed frame"),
        })
        .unwrap(),
    )
    .await
    .expect("the next sequenced frame must be processed");
    assert!(shared.store.rdv_is_tombstoned(other).unwrap());

    let warnings = test_log_since(log_mark)
        .into_iter()
        .filter(|line| {
            line.contains("without join_event_id") && line.contains(&joined_device.to_hex())
        })
        .count();
    assert_eq!(warnings, 1, "one warning per device, however often it is replayed");

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
