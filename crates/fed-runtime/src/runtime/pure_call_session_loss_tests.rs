use super::*;

async fn pending_pure_call(
    harness: &Harness,
    link: &PeerLink,
    generation: Option<u64>,
) -> (EffectRef, oneshot::Receiver<OutboundReply>) {
    let effect = EffectRef {
        incarnation: harness.store.incarnation().to_string(),
        seq: 1,
    };
    let (reply, receiver) = oneshot::channel();
    let written_on = Arc::new(std::sync::OnceLock::new());
    if let Some(generation) = generation {
        written_on.set(generation).unwrap();
    }
    link.outbound.lock().await.insert(
        effect.clone(),
        OutboundEffect {
            peer_fp: harness.peer_fp.clone(),
            reply,
            mutating: false,
            written_on,
            caller: None,
        },
    );
    (effect, receiver)
}

async fn assert_partition_outcome(
    harness: &Harness,
    effect: EffectRef,
    receiver: oneshot::Receiver<OutboundReply>,
    message: String,
) {
    let outcome = timeout(
        Duration::from_secs(30),
        harness.handler(true, 300_000).await_outcome(
            effect,
            receiver,
            CancellationToken::new(),
            None,
            None,
            tokio::time::Instant::now() + Duration::from_secs(30),
            &AtomicBool::new(false),
        ),
    )
    .await
    .expect("session loss must complete the pure call promptly");
    assert_eq!(
        outcome,
        subc_client_rs::HandlerOutcome::Error {
            code: "fed_partition".to_string(),
            message,
        }
    );
}

#[tokio::test]
async fn reachable_close_written_pure_call_names_lost_effect() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.session
        .install_with_generation(harness.handle.clone(), 7);
    let (effect, receiver) = pending_pure_call(&harness, &link, Some(7)).await;
    link.admission.set_rotating(&link.session, 4);

    // A plain close can win the race with rotation completion after a rekey.
    link.teardown_reachable_close().await;
    link.complete_rotation().await;

    let message = format!(
        "session to origin peer lost before terminal [effect:{}:{}]",
        effect.incarnation, effect.seq
    );
    assert_partition_outcome(&harness, effect, receiver, message).await;
    assert!(link.outbound.lock().await.is_empty());
    harness.cleanup();
}

#[tokio::test]
async fn reachable_close_unwritten_pure_call_has_no_effect() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.session
        .install_with_generation(harness.handle.clone(), 7);
    let (effect, receiver) = pending_pure_call(&harness, &link, None).await;
    link.admission.set_rotating(&link.session, 4);

    link.teardown_reachable_close().await;
    link.complete_rotation().await;

    assert_partition_outcome(
        &harness,
        effect,
        receiver,
        "session to origin peer lost before terminal".to_string(),
    )
    .await;
    assert!(link.outbound.lock().await.is_empty());
    harness.cleanup();
}

#[tokio::test]
async fn rotation_written_pure_call_still_names_lost_effect() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.session
        .install_with_generation(harness.handle.clone(), 7);
    let (effect, receiver) = pending_pure_call(&harness, &link, Some(7)).await;
    link.admission.set_rotating(&link.session, 4);

    link.complete_rotation().await;
    link.teardown_reachable_close().await;

    let message = format!(
        "session to origin peer lost before terminal [effect:{}:{}]",
        effect.incarnation, effect.seq
    );
    assert_partition_outcome(&harness, effect, receiver, message).await;
    assert!(link.outbound.lock().await.is_empty());
    harness.cleanup();
}

/// A computer's transport loss parks the link as dormant so parked and
/// ledgered work can move to a successor. A pure call already queued on the
/// lost session cannot: its terminal could only come back on that session.
/// The dormant close must answer it as sent and lost at once, while a call
/// that was never queued and a mutating call stay for the successor.
#[tokio::test]
async fn dormant_close_settles_only_pure_calls_written_on_the_lost_session() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let (_accepted_tx, accepted_rx) = mpsc::channel(1);
    let (_control_tx, control_rx) = mpsc::channel(1);
    let manager = ConnectionManager::new(PeerRuntime {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        origin: PeerOrigin::StaticProfile,
        admission: Arc::clone(&harness.admission),
        mutating_lane: Arc::clone(&harness.lane),
        accepted_rx,
        control_rx,
    });
    manager
        .link
        .session
        .install_with_generation(harness.handle.clone(), 7);
    let mut receivers = Vec::new();
    for (seq, mutating, written) in [(1, false, true), (2, false, false), (3, true, true)] {
        let effect = EffectRef {
            incarnation: harness.store.incarnation().to_string(),
            seq,
        };
        let (reply, receiver) = oneshot::channel();
        let written_on = Arc::new(std::sync::OnceLock::new());
        if written {
            written_on.set(7).unwrap();
        }
        manager.link.outbound.lock().await.insert(
            effect.clone(),
            OutboundEffect {
                peer_fp: harness.peer_fp.clone(),
                reply,
                mutating,
                written_on,
                caller: None,
            },
        );
        receivers.push((effect, receiver));
    }

    let class = manager
        .after_session_close(
            &CloseReason::TransportClosed { code: Some(4000) },
            CarrierKind::RelayWs,
        )
        .await;
    assert_eq!(class, SessionCloseClass::Dormant);

    let mut receivers = receivers.into_iter();
    let (written_pure, mut lost) = receivers.next().unwrap();
    assert!(
        matches!(lost.try_recv(), Ok(OutboundReply::SentCallLost(body)) if body.code == "fed_partition"),
        "the pure call queued on the lost session must be answered as sent and lost"
    );
    let outbound = manager.link.outbound.lock().await;
    assert!(!outbound.contains_key(&written_pure));
    for (effect, mut receiver) in receivers {
        assert!(
            outbound.contains_key(&effect),
            "call {} must stay for the successor",
            effect.seq
        );
        assert!(receiver.try_recv().is_err());
    }
    drop(outbound);
    drop(session);
    harness.cleanup();
}
