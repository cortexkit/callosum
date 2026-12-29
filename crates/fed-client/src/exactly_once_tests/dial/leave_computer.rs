use super::{
    dial_ordinary::ordered_keys,
    racing::{Rig, Site},
    session_proof::app_attest_hook,
    *,
};
use crate::{LeaveComputerError, LeaveComputerOutcome};
use fed_core::session::RECIPIENT_TOMBSTONED_BYE;
use serde_json::json;
use tokio_util::sync::CancellationToken;

const PAIRING_ID: &str = "original id: ~ \" \\";
const DEADLINE_MS: u64 = 10_000;
const CANCELLATION_DEADLINE_MS: u64 = 90_000;
const EMPTY: &[u8] = br#"{"modules":[]}"#;
const LEAVE: &[u8] = br#"{"modules":[{
    "module_id":"callosum","module_version":"1",
    "management":{"operations":[{"name":"callosum.phone_leave","kind":"mutate"}]}
}]}"#;
const QUERY: &[u8] = br#"{"modules":[{
    "module_id":"callosum","module_version":"1",
    "management":{"operations":[{"name":"callosum.phone_leave","kind":"query"}]}
}]}"#;

fn rig() -> Rig {
    let (computer, leaf) = ordered_keys();
    Rig::with_keys(&[("home", Site::Computer)], (leaf, computer), |client| {
        client.proof = Some(app_attest_hook());
    })
}

fn start(rig: &Rig, cancel: CancellationToken) -> JoinHandle<LeaveComputerOutcome> {
    let (client, config) = (rig.client.clone(), rig.config.clone());
    tokio::spawn(async move {
        client
            .leave_computer(&config, PAIRING_ID, DEADLINE_MS, &cancel)
            .await
    })
}

async fn accept(rig: &mut Rig, params: HelloParams) -> LeafPeer {
    let (mut stream, mut noise) = rig.authenticate().await;
    let hello = exchange_hello(&mut stream, &mut noise, &params)
        .await
        .unwrap();
    let (driver, handle, events) = SessionDriver::new(stream, noise, hello.clone(), params);
    let mut peer = LeafPeer {
        handle,
        events,
        driver: tokio::spawn(driver.run()),
        hello,
    };
    assert!(matches!(timeout(GUARD, peer.events.recv()).await.unwrap(),
        Some(SessionEvent::SessionAssertion { assertion }) if assertion == [0xa2, 1, 2, 3]));
    peer.empty_catalog().await;
    peer
}

async fn exact_call(peer: &mut LeafPeer, budget_ms: u64) -> EffectRef {
    let FedFrame { header, body } = peer.next_frame().await;
    let FedHeader::Call {
        effect,
        module,
        surface: CallSurface::Management,
        mutating: Some(true),
        deadline_ms,
        on_behalf_of: None,
        origin: None,
        deferred: None,
        framed: false,
        ..
    } = header
    else {
        panic!("expected a mutation, got {header:?}");
    };
    assert_eq!(module, "callosum");
    assert!((1..=budget_ms).contains(&deadline_ms));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        json!({"method":"callosum.phone_leave","params":{"pairing_id": PAIRING_ID}})
    );
    effect
}

async fn send_terminal(peer: &LeafPeer, effect: &EffectRef, kind: &str, body: &[u8]) {
    peer.handle
        .send(OutboundFrame {
            header_json: call_frame_header(
                &effect.incarnation,
                effect.seq,
                kind,
                false,
                true,
                false,
            ),
            body: body.to_vec(),
        })
        .await
        .unwrap();
}

async fn closed_without_another_call(mut peer: LeafPeer) {
    timeout(GUARD, async {
        while let Some(event) = peer.events.recv().await {
            assert!(
                !matches!(
                    event,
                    SessionEvent::Frame(FedFrame {
                        header: FedHeader::Call { .. },
                        ..
                    })
                ),
                "departure sent another call: {event:?}"
            );
        }
        (&mut peer.driver).await.unwrap();
    })
    .await
    .unwrap();
}

async fn finish(leaving: JoinHandle<LeaveComputerOutcome>) -> LeaveComputerOutcome {
    timeout(GUARD, leaving).await.unwrap().unwrap()
}

#[tokio::test]
async fn departure_sends_exactly_the_advertised_mutation_and_preserves_its_verdict() {
    for (kind, body) in [
        ("response", b"{}".as_slice()),
        (
            "error",
            br#"{"code":"pairing_changed","message":"old pairing"}"#.as_slice(),
        ),
        (
            "error",
            br#"{"code":"fed_internal","message":"internal error"}"#.as_slice(),
        ),
        ("response", br#"{"ok":true}"#.as_slice()),
    ] {
        let mut rig = rig();
        let leaving = start(&rig, CancellationToken::new());
        let mut peer = accept(&mut rig, serving_hello()).await;
        peer.send(json!({"type":"catalog","generation":1}), LEAVE)
            .await;
        let effect = exact_call(&mut peer, DEADLINE_MS).await;
        send_terminal(&peer, &effect, kind, body).await;
        let result = finish(leaving).await;
        match body {
            b"{}" => assert!(
                matches!(result, LeaveComputerOutcome::Confirmed),
                "{result:?}"
            ),
            _ if body
                .windows(b"pairing_changed".len())
                .any(|part| part == b"pairing_changed") =>
            {
                assert!(
                    matches!(result, LeaveComputerOutcome::PairingChanged),
                    "{result:?}"
                )
            }
            _ => assert!(
                matches!(result, LeaveComputerOutcome::Unknown(_)),
                "{result:?}"
            ),
        }
        closed_without_another_call(peer).await;
        assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn departure_refuses_unlisted_query_or_missing_effects_without_sending() {
    for (catalog, effects) in [(EMPTY, true), (QUERY, true), (LEAVE, false)] {
        let mut rig = rig();
        let mut hello = serving_hello();
        if !effects {
            hello
                .features
                .retain(|feature| feature != FEATURE_EFFECTS_V1 && feature != FEATURE_EFFECTS_V2);
        }
        let leaving = start(&rig, CancellationToken::new());
        let peer = accept(&mut rig, hello).await;
        peer.send(json!({"type":"catalog","generation":1}), catalog)
            .await;
        let result = finish(leaving).await;
        assert!(
            matches!(result, LeaveComputerOutcome::Unsupported),
            "{result:?}"
        );
        closed_without_another_call(peer).await;
        assert!(rig.store.state.lock().unwrap().rows.is_empty());
        assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn departure_and_ordinary_links_are_exclusive_in_both_directions() {
    let mut rig = rig();
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let peer = accept(&mut rig, serving_hello()).await;
    timeout(GUARD, link.session()).await.unwrap().unwrap();
    let busy = finish(start(&rig, CancellationToken::new())).await;
    assert!(
        matches!(
            busy,
            LeaveComputerOutcome::Failed(LeaveComputerError::Coordinator(
                CoordinatorError::LeafConnectionBusy
            ))
        ),
        "{busy:?}"
    );
    assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
    timeout(GUARD, link.close()).await.unwrap();
    closed_without_another_call(peer).await;

    let leaving = start(&rig, CancellationToken::new());
    let mut peer = accept(&mut rig, serving_hello()).await;
    assert!(matches!(
        rig.client.reconnect_leaf(rig.config.clone()),
        Err(CoordinatorError::LeafConnectionBusy)
    ));
    assert!(matches!(
        rig.client.dial_leaf(&rig.config).await,
        Err(LeafSessionError::Coordinator(
            CoordinatorError::LeafConnectionBusy
        ))
    ));
    assert_eq!(rig.net.opened.lock().unwrap().len(), 2);
    peer.send(json!({"type":"catalog","generation":1}), LEAVE)
        .await;
    let effect = exact_call(&mut peer, DEADLINE_MS).await;
    send_terminal(&peer, &effect, "response", b"{}").await;
    assert!(matches!(
        finish(leaving).await,
        LeaveComputerOutcome::Confirmed
    ));
    closed_without_another_call(peer).await;

    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let mut peer = accept(&mut rig, serving_hello()).await;
    // The successor verifies the recorded departure through ordinary recovery,
    // without sending a second mutation.
    assert_eq!(
        peer.next_frame().await.header,
        FedHeader::EffectStatus {
            effect: effect.clone()
        }
    );
    peer.handle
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
    timeout(GUARD, link.session()).await.unwrap().unwrap();
    timeout(GUARD, link.close()).await.unwrap();
    closed_without_another_call(peer).await;
    assert_eq!(rig.net.opened.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn departure_cancellation_after_send_closes_the_session_and_leaves_the_row() {
    let mut rig = rig();
    let cancel = CancellationToken::new();
    let leaving = tokio::spawn({
        let (client, config, cancel) = (rig.client.clone(), rig.config.clone(), cancel.clone());
        async move {
            // Cancellation has to join before the call would time out on its own.
            client
                .leave_computer(&config, PAIRING_ID, CANCELLATION_DEADLINE_MS, &cancel)
                .await
        }
    });
    let mut peer = accept(&mut rig, serving_hello()).await;
    peer.send(json!({"type":"catalog","generation":1}), LEAVE)
        .await;
    let effect = exact_call(&mut peer, CANCELLATION_DEADLINE_MS).await;
    cancel.cancel();
    let outcome = finish(leaving).await;
    assert!(
        matches!(
            outcome,
            LeaveComputerOutcome::Unknown(LeaveComputerError::Cancelled)
        ),
        "{outcome:?}"
    );
    closed_without_another_call(peer).await;
    let state = rig.store.state.lock().unwrap();
    let (_, row) = state
        .rows
        .get(&effect.seq)
        .expect("cancel left a row to recover");
    assert!(matches!(row.state, SendLogState::Unsettled));
    assert_eq!(state.rows.len(), 1);
    assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn departure_only_reports_remote_removal_on_an_authenticated_goodbye() {
    for authenticated_bye in [true, false] {
        let mut rig = rig();
        let leaving = start(&rig, CancellationToken::new());
        let (mut stream, mut noise) = rig.authenticate().await;
        if authenticated_bye {
            let frame = encode_frame(
                &serde_json::to_vec(&json!({"type":"bye","code":RECIPIENT_TOMBSTONED_BYE}))
                    .unwrap(),
                &[],
            )
            .unwrap();
            noise.send_all(&mut stream, &frame).await.unwrap();
        }
        drop(stream);
        let outcome = finish(leaving).await;
        if authenticated_bye {
            assert!(
                matches!(outcome, LeaveComputerOutcome::RemovedByComputer),
                "{outcome:?}"
            );
        } else {
            assert!(
                matches!(
                    outcome,
                    LeaveComputerOutcome::Failed(LeaveComputerError::Dial(_))
                ),
                "{outcome:?}"
            );
        }
        assert!(rig.store.state.lock().unwrap().rows.is_empty());
    }
}

#[tokio::test]
async fn departure_checks_input_before_a_lower_key_lan_dial() {
    let mut rig = Rig::with_client(&[("home", Site::Computer)], |client| {
        client.proof = Some(app_attest_hook());
    });
    let cancel = CancellationToken::new();
    for id in ["", "contains\ncontrol", "non-ASCII é", &"a".repeat(129)] {
        assert!(matches!(
            rig.client
                .leave_computer(&rig.config, id, DEADLINE_MS, &cancel)
                .await,
            LeaveComputerOutcome::Failed(LeaveComputerError::InvalidPairingId)
        ));
    }
    assert!(matches!(
        rig.client
            .leave_computer(&rig.config, PAIRING_ID, 0, &cancel)
            .await,
        LeaveComputerOutcome::Failed(LeaveComputerError::InvalidDeadline)
    ));
    let mut same_key = rig.config.clone();
    same_key.peer = same_key.identity.public_key();
    assert!(matches!(
        rig.client
            .leave_computer(&same_key, PAIRING_ID, DEADLINE_MS, &cancel)
            .await,
        LeaveComputerOutcome::Failed(LeaveComputerError::Dial(LeafSessionError::NoCandidates))
    ));
    assert!(rig.net.opened.lock().unwrap().is_empty());

    // This phone has the lower key and only a LAN address, with no relay.
    let mut leaving = start(&rig, cancel);
    let mut peer = tokio::select! {
        result = &mut leaving => panic!("departure ended before the LAN dial: {result:?}"),
        peer = accept(&mut rig, serving_hello()) => peer,
    };
    peer.send(json!({"type":"catalog","generation":1}), LEAVE)
        .await;
    let effect = exact_call(&mut peer, DEADLINE_MS).await;
    send_terminal(&peer, &effect, "response", b"{}").await;
    assert!(matches!(
        finish(leaving).await,
        LeaveComputerOutcome::Confirmed
    ));
    closed_without_another_call(peer).await;
    assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn departure_does_not_displace_an_installed_one_shot_session() {
    let mut rig = rig();
    let opening = tokio::spawn({
        let client = rig.client.clone();
        let config = rig.config.clone();
        async move { client.dial_leaf(&config).await }
    });
    let peer = accept(&mut rig, serving_hello()).await;
    let session = timeout(GUARD, opening).await.unwrap().unwrap().unwrap();
    let outcome = finish(start(&rig, CancellationToken::new())).await;
    assert!(
        matches!(
            outcome,
            LeaveComputerOutcome::Failed(LeaveComputerError::Coordinator(
                CoordinatorError::LeafConnectionBusy
            ))
        ),
        "{outcome:?}"
    );
    assert!(session.accepting_calls());
    assert_eq!(rig.net.opened.lock().unwrap().len(), 1);
    session.close();
    closed_without_another_call(peer).await;
}
