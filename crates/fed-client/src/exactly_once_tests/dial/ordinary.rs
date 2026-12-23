use super::*;
use cortexkit_fed_client::{
    control::{relay_control_channel, RelayGrantTicket},
    LeafDialConfig, RelayCarrier, TargetRelayPairing,
};
use fed_core::{
    rdv::{
        canonical_json, lower_pubkey_initiates, ClientMessage, DecimalString, PipeSide,
        RelayChallenge, RelayGrant, RelayReady, ServerMessage,
    },
    remote_pair::{Mode, Purpose},
    session::FEATURE_PRESENCE_REVIEW_V1,
    transport::{initiate_remote_pairing, WsCarrier},
};
use futures_util::SinkExt;
use tokio::{io::AsyncReadExt, net::TcpListener, sync::Notify};
use tokio_tungstenite::{accept_async, tungstenite::Message};

pub(super) fn ordered_keys() -> (DeviceKeypair, DeviceKeypair) {
    let a = DeviceKeypair::generate().unwrap();
    loop {
        let b = DeviceKeypair::generate().unwrap();
        if lower_pubkey_initiates(a.public(), b.public()) {
            return (a, b);
        }
        if lower_pubkey_initiates(b.public(), a.public()) {
            return (b, a);
        }
    }
}

fn config(leaf: &DeviceKeypair, peer: &DeviceKeypair, direct: Vec<String>) -> LeafDialConfig {
    let mut config = LeafDialConfig::new(Arc::new(leaf.clone()), "leaf".into(), peer.public());
    config.direct = direct;
    config
}

#[tokio::test]
async fn leaf_dial_future_stays_small() {
    let client = Client::new(MemoryStore::new());
    let (leaf, peer) = ordered_keys();
    let config = config(&leaf, &peer, vec![]);
    let size = std::mem::size_of_val(&client.dial_leaf(&config));

    // Debug builds can move the dial future through multiple stack frames.
    // Keep its inline state small enough to leave room on Windows threads.
    const MAX_DIAL_FUTURE_BYTES: usize = 24 * 1024;
    assert!(
        size <= MAX_DIAL_FUTURE_BYTES,
        "leaf dial future is {size} bytes (limit: {MAX_DIAL_FUTURE_BYTES})"
    );
}

#[tokio::test]
async fn leaf_dial_refuses_unpinned_tombstoned_and_unreadable_before_connect() {
    let store = MemoryStore::new();
    let client = Client::new(Arc::clone(&store));
    let (leaf, peer) = ordered_keys();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = config(
        &leaf,
        &peer,
        vec![listener.local_addr().unwrap().to_string()],
    );
    assert!(matches!(
        client.dial_leaf(&config).await,
        Err(LeafSessionError::NotAdmitted)
    ));

    store.pin_peer(peer.public()).unwrap();
    store.state.lock().unwrap().tombstones.insert(peer.public());
    assert!(matches!(
        client.dial_leaf(&config).await,
        Err(LeafSessionError::NotAdmitted)
    ));

    {
        let mut state = store.state.lock().unwrap();
        state.tombstones.clear();
        state.tombstone_lookup_failed = true;
    }
    assert!(matches!(
        client.dial_leaf(&config).await,
        Err(LeafSessionError::NotAdmitted)
    ));
    assert!(
        timeout(ABSENCE, listener.accept()).await.is_err(),
        "refused dial opened a socket"
    );
}

#[tokio::test]
async fn leaf_dial_checks_admission_before_hello_even_on_an_authenticated_transport() {
    let client = Client::new(MemoryStore::new());
    let ((local, leaf_noise), (mut remote, _)) = leaf_transport().await;
    let opened = timeout(
        GUARD,
        client.open_leaf_session(local, leaf_noise, "leaf".into()),
    )
    .await
    .unwrap();
    assert!(matches!(opened, Err(LeafSessionError::NotAdmitted)));
    assert_eq!(
        timeout(GUARD, remote.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0,
        "refused transport wrote hello bytes"
    );
}

#[tokio::test]
async fn leaf_dial_checks_admission_after_hello_before_catalog_or_install() {
    let store = MemoryStore::new();
    let client = Client::new(Arc::clone(&store));
    let ((local, leaf_noise), (mut remote, mut server_noise)) = leaf_transport().await;
    let peer = leaf_noise.peer_static();
    store.pin_peer(peer).unwrap();
    let script = async {
        let mut plaintext = Vec::new();
        assert!(
            server_noise
                .recv_chunk(&mut remote, &mut plaintext)
                .await
                .unwrap()
                > 0
        );
        let mut assembler = FrameAssembler::new(1024 * 1024);
        assert!(matches!(
            assembler.feed(&plaintext).unwrap()[0].header,
            FedHeader::Hello(_)
        ));
        store.state.lock().unwrap().pins.remove(&peer);
        let hello =
            encode_frame(&encode_hello(&serving_hello(), &Default::default()), &[]).unwrap();
        server_noise.send_all(&mut remote, &hello).await.unwrap();
    };
    let (opened, ()) = timeout(GUARD, async {
        tokio::join!(
            client.open_leaf_session(local, leaf_noise, "leaf".into()),
            script
        )
    })
    .await
    .unwrap();
    assert!(matches!(opened, Err(LeafSessionError::NotAdmitted)));
    assert_eq!(store.state.lock().unwrap().catalog, 0);
    assert_eq!(
        timeout(GUARD, remote.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn leaf_dial_higher_key_cannot_open_ordinary_relay() {
    let store = MemoryStore::new();
    let client = Client::new(Arc::clone(&store));
    let (peer, leaf) = ordered_keys();
    store.pin_peer(peer.public()).unwrap();
    let (control, _requests) = relay_control_channel();
    let mut config = config(&leaf, &peer, vec![]);
    config.relay = Some((control, Arc::new(leaf)));
    // An attempted control request would wait for the deliberately undriven
    // receiver. NoCandidates means the key order stopped it before the request.
    assert!(matches!(
        timeout(ABSENCE, client.dial_leaf(&config)).await,
        Ok(Err(LeafSessionError::NoCandidates))
    ));
}

/// Where no address answers, the relay carries the session.
#[tokio::test]
async fn leaf_dial_opens_its_session_over_the_relay() {
    let store = MemoryStore::new();
    let client = Client::new(Arc::clone(&store));
    let (leaf, peer) = ordered_keys();
    store.pin_peer(peer.public()).unwrap();
    let pipe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused = unused.local_addr().unwrap().to_string();
    drop(unused);
    let (control, mut requests) = relay_control_channel();
    let mut config = config(&leaf, &peer, vec![refused]);
    config.relay = Some((control, Arc::new(leaf.clone())));
    let computer = async {
        let request = requests.recv().await.unwrap();
        assert_eq!(request.peer, peer.public());
        request
            .response
            .send(Ok(ticket_for(&pipe, peer.public(), PipeSide::A)))
            .unwrap();
        let mut carrier = accept_pipe(&pipe).await;
        let mut noise = respond(&mut carrier, Arc::new(peer.clone()), &[leaf.public()])
            .await
            .unwrap();
        let params = serving_hello();
        let hello = exchange_hello(&mut carrier, &mut noise, &params)
            .await
            .unwrap();
        let (driver, handle, events) = SessionDriver::new(carrier, noise, hello.clone(), params);
        let mut server = LeafPeer {
            handle,
            events,
            driver: tokio::spawn(driver.run()),
            hello,
        };
        server.empty_catalog().await;
        server
    };
    let (session, _server) = timeout(GUARD, async {
        tokio::join!(client.dial_leaf(&config), computer)
    })
    .await
    .unwrap();
    assert_eq!(session.unwrap().peer_epoch().ledger_epoch, EPOCH);
}

const PIPE_ID: &str = "01JTESTREAYZPJPE0000000000";

pub(super) fn ticket(listener: &TcpListener, peer: PublicKey) -> RelayGrantTicket {
    ticket_for(listener, peer, PipeSide::B)
}

pub(super) fn ticket_for(
    listener: &TcpListener,
    peer: PublicKey,
    side: PipeSide,
) -> RelayGrantTicket {
    let address = listener.local_addr().unwrap();
    RelayGrantTicket::received_now(
        "test-account".into(),
        format!("ws://{address}"),
        true,
        RelayGrant {
            of_seq: None,
            server_seq: DecimalString::from(1_u64),
            pipe_id: PIPE_ID.into(),
            relay_url: format!("ws://{address}/v1/pipe/{PIPE_ID}"),
            pipe_token: "dGVzdC10b2tlbg".into(),
            side,
            peer: peer.to_hex(),
            issued_at_ms: DecimalString::from(1_u64),
            expires_at_ms: DecimalString::from(60_001_u64),
        },
    )
}

struct Ceremony {
    target: PublicKey,
    accepted: Notify,
}

#[async_trait::async_trait]
impl TargetRelayPairing for Ceremony {
    fn current_attempt(&self, peer: PublicKey) -> Option<u64> {
        (self.target == peer).then_some(12)
    }

    async fn accept(&self, attempt: u64, _: RelayCarrier, noise: NoiseSession) {
        assert_eq!(attempt, 12);
        assert!(!noise.is_initiator());
        assert_eq!(noise.peer_static(), self.target);
        self.accepted.notify_one();
    }
}

pub(super) async fn accept_pipe(
    listener: &TcpListener,
) -> WsCarrier<tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>> {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut ws = accept_async(tcp).await.unwrap();
    let challenge = ServerMessage::RelayChallenge(RelayChallenge {
        challenge_id: "01J4K9M3T2D0RZ1P1A9P7D6V5Q".into(),
        nonce: "0a".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::from(1_u64),
    });
    ws.send(Message::Text(canonical_json(&challenge).unwrap().into()))
        .await
        .unwrap();
    let proof = ws.next().await.unwrap().unwrap();
    assert!(matches!(
        serde_json::from_str::<ClientMessage>(proof.to_text().unwrap()).unwrap(),
        ClientMessage::RelayHello(_)
    ));
    let ready = ServerMessage::RelayReady(RelayReady { server_seq: None });
    ws.send(Message::Text(canonical_json(&ready).unwrap().into()))
        .await
        .unwrap();
    WsCarrier::new(ws)
}

#[tokio::test]
async fn leaf_dial_higher_key_side_b_without_matching_pending_attempt_writes_nothing() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let (peer, leaf) = ordered_keys();
    store.pin_peer(peer.public()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ticket = ticket(&listener, peer.public());
    let leaf = Arc::new(leaf);
    let wrong_peer = Arc::new(Ceremony {
        target: leaf.public(),
        accepted: Notify::new(),
    });
    for pairing in [None, Some(wrong_peer as Arc<dyn TargetRelayPairing>)] {
        let routed = client
            .route_leaf_relay(leaf.clone(), leaf.clone(), ticket.clone(), pairing)
            .unwrap();
        assert!(!timeout(GUARD, routed).await.unwrap().unwrap().unwrap());
    }
    assert!(
        timeout(ABSENCE, listener.accept()).await.is_err(),
        "a refused grant must not open its relay websocket or answer Noise"
    );
}

#[tokio::test]
async fn leaf_dial_higher_key_side_b_uses_only_mode_02_for_matching_unpinned_target() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (peer, leaf) = ordered_keys();
    let (peer, leaf) = (Arc::new(peer), Arc::new(leaf));
    let pairing = Arc::new(Ceremony {
        target: peer.public(),
        accepted: Notify::new(),
    });
    for mode in [None, Some(Mode::TargetRelay)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routed = client
            .route_leaf_relay(
                leaf.clone(),
                leaf.clone(),
                ticket(&listener, peer.public()),
                Some(pairing.clone()),
            )
            .unwrap();
        let (noise, admitted) = timeout(GUARD, async {
            tokio::join!(
                async {
                    let mut carrier = accept_pipe(&listener).await;
                    match mode {
                        None => initiate(&mut carrier, peer.clone(), leaf.public()).await,
                        Some(mode) => {
                            initiate_remote_pairing(
                                &mut carrier,
                                peer.clone(),
                                leaf.public(),
                                Purpose::Pair,
                                mode,
                            )
                            .await
                        }
                    }
                },
                routed
            )
        })
        .await
        .unwrap();
        assert_eq!(admitted.unwrap().unwrap(), mode.is_some());
        if mode.is_some() {
            assert_eq!(noise.unwrap().peer_static(), leaf.public());
            timeout(GUARD, pairing.accepted.notified()).await.unwrap();
        } else {
            assert!(noise.is_err(), "the leaf answered an ordinary Noise trial");
        }
    }
}

#[tokio::test]
async fn leaf_dial_tries_next_carrier_after_hello_transport_loss() {
    let store = MemoryStore::new();
    let client = Client::new(Arc::clone(&store));
    let (leaf, peer) = ordered_keys();
    store.pin_peer(peer.public()).unwrap();
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = config(
        &leaf,
        &peer,
        [first.local_addr().unwrap(), second.local_addr().unwrap()]
            .map(|addr| addr.to_string())
            .to_vec(),
    );
    let responder = tokio::spawn(async move {
        let (mut tcp, _) = first.accept().await.unwrap();
        respond(&mut tcp, Arc::new(peer.clone()), &[leaf.public()])
            .await
            .unwrap();
        drop(tcp);

        let (mut tcp, _) = second.accept().await.unwrap();
        let mut noise = respond(&mut tcp, Arc::new(peer), &[leaf.public()])
            .await
            .unwrap();
        let params = serving_hello();
        let hello = exchange_hello(&mut tcp, &mut noise, &params).await.unwrap();
        let (driver, handle, events) = SessionDriver::new(tcp, noise, hello.clone(), params);
        let mut server = LeafPeer {
            handle,
            events,
            driver: tokio::spawn(driver.run()),
            hello,
        };
        server.empty_catalog().await;
        server
    });
    let opened = timeout(GUARD, client.dial_leaf(&config))
        .await
        .unwrap()
        .unwrap();
    let _server = timeout(GUARD, responder).await.unwrap().unwrap();
    assert_eq!(opened.peer_epoch().ledger_epoch, EPOCH);
}

#[tokio::test]
async fn leaf_dial_tries_next_carrier_after_recovery_response_timeout() {
    let client = Client::new(MemoryStore::new());
    let (leaf, peer) = ordered_keys();
    let effect = seed_leaf_recovery(&client, peer.public()).await;
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = config(
        &leaf,
        &peer,
        [first.local_addr().unwrap(), second.local_addr().unwrap()]
            .map(|address| address.to_string())
            .to_vec(),
    );
    let responders = tokio::spawn({
        let effect = effect.clone();
        async move {
            let mut stalled = accept_ordinary_leaf(&first, &leaf, &peer, serving_hello()).await;
            stalled.empty_catalog().await;
            assert!(
                matches!(stalled.next_frame().await.header, FedHeader::EffectStatus { effect: actual } if actual == effect)
            );
            let mut healthy = accept_ordinary_leaf(&second, &leaf, &peer, serving_hello()).await;
            healthy.empty_catalog().await;
            assert!(
                matches!(healthy.next_frame().await.header, FedHeader::EffectStatus { effect: actual } if actual == effect)
            );
            healthy
                .handle
                .send(OutboundFrame {
                    header_json: effect_status_result_header(
                        &effect.incarnation,
                        effect.seq,
                        EPOCH,
                        EffectStatusKind::Recorded,
                        Some(CallFrameKind::Response),
                        false,
                        true,
                    ),
                    body: b"{}".to_vec(),
                })
                .await
                .unwrap();
            healthy
        }
    });
    timeout(GUARD, client.dial_leaf(&config))
        .await
        .unwrap()
        .unwrap();
    let _peer = timeout(GUARD, responders).await.unwrap().unwrap();
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Recorded { .. }
    ));
}

pub(super) async fn seed_leaf_recovery(client: &Client, peer: PublicKey) -> EffectRef {
    client
        .store_call(move |store| {
            store.pin_peer(peer)?;
            let effect = EffectRef {
                incarnation: ORIGIN_INCARNATION.into(),
                seq: store.next_sequence()?,
            };
            store.record_intent(
                &PeerEpoch {
                    fingerprint: peer.fingerprint(),
                    incarnation: PEER_INCARNATION.into(),
                    ledger_epoch: EPOCH.into(),
                },
                &effect,
                "remote",
                "put",
            )?;
            Ok(effect)
        })
        .await
        .unwrap()
}

async fn accept_ordinary_leaf(
    listener: &TcpListener,
    leaf: &DeviceKeypair,
    peer: &DeviceKeypair,
    params: HelloParams,
) -> LeafPeer {
    let (mut tcp, _) = timeout(GUARD, listener.accept()).await.unwrap().unwrap();
    let mut noise = respond(&mut tcp, Arc::new(peer.clone()), &[leaf.public()])
        .await
        .unwrap();
    let hello = exchange_hello(&mut tcp, &mut noise, &params).await.unwrap();
    let (driver, handle, events) = SessionDriver::new(tcp, noise, hello.clone(), params);
    LeafPeer {
        handle,
        events,
        driver: tokio::spawn(driver.run()),
        hello,
    }
}

#[tokio::test]
async fn leaf_reconnect_reads_presence_review_from_each_peer_hello() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let (leaf, peer) = ordered_keys();
    store.pin_peer(peer.public()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let link = client
        .reconnect_leaf(config(
            &leaf,
            &peer,
            vec![listener.local_addr().unwrap().to_string()],
        ))
        .unwrap();

    let mut params = serving_hello();
    params.features.push(FEATURE_PRESENCE_REVIEW_V1.into());
    let mut first = accept_ordinary_leaf(&listener, &leaf, &peer, params).await;
    let session = timeout(GUARD, link.session()).await.unwrap().unwrap();
    assert!(session.peer_announces_presence_review());
    assert!(!first
        .hello
        .peer_offered_features
        .iter()
        .any(|feature| feature == FEATURE_PRESENCE_REVIEW_V1));
    first.handle.fence();
    timeout(GUARD, &mut first.driver).await.unwrap().unwrap();

    let mut next = accept_ordinary_leaf(&listener, &leaf, &peer, serving_hello()).await;
    let session = timeout(GUARD, link.session()).await.unwrap().unwrap();
    assert!(!session.peer_announces_presence_review());
    timeout(GUARD, link.shutdown()).await.unwrap();
    timeout(GUARD, &mut next.driver).await.unwrap().unwrap();
}

#[tokio::test]
async fn leaf_reconnect_reports_poisoned_epoch_and_uses_maximum_backoff() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let (leaf, peer) = ordered_keys();
    store.pin_peer(peer.public()).unwrap();
    store
        .poison_epoch(&peer.public().fingerprint(), EPOCH, "contradictory status")
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let link = client
        .reconnect_leaf(config(
            &leaf,
            &peer,
            vec![listener.local_addr().unwrap().to_string()],
        ))
        .unwrap();
    let (mut tcp, _) = timeout(GUARD, listener.accept()).await.unwrap().unwrap();
    let mut noise = respond(&mut tcp, Arc::new(peer.clone()), &[leaf.public()])
        .await
        .unwrap();
    exchange_hello(&mut tcp, &mut noise, &serving_hello())
        .await
        .unwrap();
    timeout(GUARD, async {
        tokio::select! {
            result = link.session() => assert!(matches!(result, Err(CoordinatorError::PoisonedEpoch))),
            _ = listener.accept() => panic!("peer was redialed before the host received a poisoned-epoch error"),
        }
    }).await.unwrap();

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(
        listener.accept().now_or_never().is_none(),
        "poisoned peer was redialed at the normal initial delay"
    );
    assert!(matches!(
        link.session().now_or_never(),
        Some(Err(CoordinatorError::PoisonedEpoch))
    ));
    tokio::time::resume();

    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    link.update_direct_candidates(vec![next.local_addr().unwrap().to_string()]);
    let mut params = serving_hello();
    params.ledger_epoch = "new-unpoisoned-epoch".into();
    let mut successor = accept_ordinary_leaf(&next, &leaf, &peer, params.clone()).await;
    // The peer must receive a post-hello frame before the host asks again;
    // hello exchange alone does not mean the leaf has observed the new epoch.
    successor.empty_catalog().await;
    let ready = timeout(GUARD, link.session()).await.unwrap().unwrap();
    assert_eq!(ready.peer_epoch().ledger_epoch, params.ledger_epoch);
}

#[tokio::test]
async fn leaf_reconnect_clears_previous_poison_while_new_epoch_recovers() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (leaf, peer) = ordered_keys();
    let effect = seed_leaf_recovery(&client, peer.public()).await;
    let fingerprint = peer.public().fingerprint();
    client
        .store_call(move |store| store.poison_epoch(&fingerprint, EPOCH, "test contradiction"))
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let link = client
        .reconnect_leaf(config(&leaf, &peer, vec![address.clone()]))
        .unwrap();
    let _old = accept_ordinary_leaf(&listener, &leaf, &peer, serving_hello()).await;
    assert!(matches!(
        timeout(GUARD, link.session()).await.unwrap(),
        Err(CoordinatorError::PoisonedEpoch)
    ));

    link.update_direct_candidates(vec![address]);
    let mut params = serving_hello();
    params.ledger_epoch = "new-unpoisoned-epoch".into();
    let mut successor = accept_ordinary_leaf(&listener, &leaf, &peer, params.clone()).await;
    successor.empty_catalog().await;
    assert!(
        matches!(successor.next_frame().await.header, FedHeader::EffectStatus { effect: actual } if actual == effect)
    );
    assert!(
        link.session().now_or_never().is_none(),
        "the link must wait during recovery, not report the old epoch's poison"
    );
    successor
        .handle
        .send(OutboundFrame {
            header_json: effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                &params.ledger_epoch,
                EffectStatusKind::NotFound,
                None,
                false,
                true,
            ),
            body: Vec::new(),
        })
        .await
        .unwrap();
    let installed = timeout(GUARD, link.session()).await.unwrap().unwrap();
    assert_eq!(installed.peer_epoch().ledger_epoch, params.ledger_epoch);
    assert!(matches!(
        row_state(&client, effect).await,
        SendLogState::Ambiguous
    ));
}

#[tokio::test]
async fn leaf_dial_reconnects_to_updated_candidates_and_shuts_down() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let (peer, leaf) = ordered_keys();
    store.pin_peer(peer.public()).unwrap();
    let link = client.reconnect_leaf(config(&leaf, &peer, vec![])).unwrap();
    assert_eq!(link.applied_catalog(), None);
    let mut pending = Box::pin(link.session());
    assert!(timeout(ABSENCE, pending.as_mut()).await.is_err());

    let mut last_generation = 0;
    for index in 0..2u64 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        link.update_direct_candidates(vec![listener.local_addr().unwrap().to_string()]);
        let (mut tcp, _) = timeout(GUARD, listener.accept()).await.unwrap().unwrap();
        let mut noise = respond(&mut tcp, Arc::new(peer.clone()), &[leaf.public()])
            .await
            .unwrap();
        let mut params = serving_hello();
        params.ledger_epoch = format!("epoch-{index}");
        let hello = exchange_hello(&mut tcp, &mut noise, &params).await.unwrap();
        let (driver, handle, events) = SessionDriver::new(tcp, noise, hello.clone(), params);
        let mut server = LeafPeer {
            handle,
            events,
            driver: tokio::spawn(driver.run()),
            hello,
        };
        let session = if index == 0 {
            timeout(GUARD, pending.as_mut()).await.unwrap().unwrap()
        } else {
            timeout(GUARD, link.session()).await.unwrap().unwrap()
        };
        assert_eq!(session.peer_epoch().ledger_epoch, format!("epoch-{index}"));
        assert_eq!(link.applied_catalog(), None);
        let generation = server.empty_catalog().await;
        assert!(generation > last_generation);
        last_generation = generation;
        server
            .send(
                serde_json::json!({"type": "catalog", "generation": generation}),
                br#"{"modules":[]}"#,
            )
            .await;
        let applied = timeout(GUARD, session.wait_for_catalog_change(None))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(applied.generation, generation);
        assert_eq!(link.applied_catalog(), Some(applied));
        server.handle.fence();
    }
    timeout(GUARD, link.shutdown()).await.unwrap();
    assert_eq!(link.applied_catalog(), None);
    assert!(matches!(
        link.session().await,
        Err(CoordinatorError::Stopped)
    ));
}

/// Shutting down a reconnecting leaf link ends its connected session with
/// `fed_shutdown`: the reconnect task stops redialing without fencing the
/// session before the driver has written the bye.
#[tokio::test]
async fn reconnecting_leaf_shutdown_says_goodbye() {
    let store = MemoryStore::new();
    let client = Arc::new(Client::new(Arc::clone(&store)));
    let (peer, leaf) = ordered_keys();
    store.pin_peer(peer.public()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let link = client
        .reconnect_leaf(config(
            &leaf,
            &peer,
            vec![listener.local_addr().unwrap().to_string()],
        ))
        .unwrap();
    let (mut tcp, _) = timeout(GUARD, listener.accept()).await.unwrap().unwrap();
    let mut noise = respond(&mut tcp, Arc::new(peer.clone()), &[leaf.public()])
        .await
        .unwrap();
    let params = serving_hello();
    let hello = exchange_hello(&mut tcp, &mut noise, &params).await.unwrap();
    let (driver, handle, events) = SessionDriver::new(tcp, noise, hello.clone(), params);
    let mut server = LeafPeer {
        handle,
        events,
        driver: tokio::spawn(driver.run()),
        hello,
    };
    timeout(GUARD, link.session()).await.unwrap().unwrap();
    server.empty_catalog().await;
    timeout(GUARD, link.shutdown()).await.unwrap();
    let closed = peer_close_reason(&mut server).await;
    assert!(
        matches!(&closed, Some(CloseReason::PeerBye { code }) if code == "fed_shutdown"),
        "the link's peer saw {closed:?}"
    );
}
