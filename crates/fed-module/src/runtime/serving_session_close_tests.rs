// How a serving session closes when its own plumbing ends rather than the
// peer or the transport: an activation that never opened the startup
// barrier, and a session event channel that ends without a `Closed` event.
// Also the health reason for a catalog whose manifests cannot be serialized.

use super::*;

/// An activation that is cancelled or unwinds drops the barrier's sender
/// without sending. Serving admission never opened for that session, so the
/// wait must close it, queueing a BYE for the peer, instead of reporting the
/// barrier as passed and going on to serve.
#[tokio::test]
async fn abandoned_startup_barrier_closes_the_session_fenced() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _driver_events, dispatch, _link) = harness.peer_session(None, None);
    let pending = pending_status_queries();
    let (pending_tx, pending_rx) = oneshot::channel();
    pending.lock().await.insert(
        EffectRef {
            incarnation: INC_B.to_string(),
            seq: 99,
        },
        pending_tx,
    );
    let mut queue = StartupEventQueue::with_policy(
        session.startup_buffer_policy,
        Arc::clone(&session.shared.startup_buffer_budget),
    );
    // The event channel stays open, so the dropped barrier is the only thing
    // the wait can observe.
    let (_event_tx, mut event_rx) = mpsc::channel(1);
    let (barrier_tx, barrier_rx) = oneshot::channel::<()>();
    drop(barrier_tx);
    let catalog_rx = session.shared.catalog_tx.subscribe();

    let reason = timeout(
        Duration::from_secs(30),
        session.wait_for_startup_barrier(
            &mut event_rx,
            &mut queue,
            StartupBarrier {
                done: barrier_rx,
                pending_status: Arc::clone(&pending),
            },
            &catalog_rx,
        ),
    )
    .await
    .expect("an abandoned startup barrier must not hang the wait");

    assert!(
        matches!(
            reason,
            Some(CloseReason::LocalBye { ref code }) if code == "fed_admission_fenced"
        ),
        "an abandoned startup barrier must close the session, got {reason:?}"
    );
    harness
        .wait_for_peer_bye("fed_admission_fenced", Duration::from_secs(30))
        .await;
    assert!(pending.lock().await.is_empty());
    assert!(pending_rx.await.is_err());
    assert_eq!(dispatch.dispatched_calls(), 0);
    harness.cleanup();
}

/// The event channel ending before the barrier opens is a lost session, not
/// a local shutdown: no BYE was sent.
#[tokio::test]
async fn event_channel_end_before_the_barrier_is_a_transport_close() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _driver_events, _dispatch, _link) = harness.peer_session(None, None);
    let mut queue = StartupEventQueue::with_policy(
        session.startup_buffer_policy,
        Arc::clone(&session.shared.startup_buffer_budget),
    );
    let (event_tx, mut event_rx) = mpsc::channel::<SessionEvent>(1);
    drop(event_tx);
    // The barrier stays pending, so the ended channel is the only thing the
    // wait can observe.
    let (_barrier_tx, barrier_rx) = oneshot::channel::<()>();
    let catalog_rx = session.shared.catalog_tx.subscribe();

    let reason = timeout(
        Duration::from_secs(30),
        session.wait_for_startup_barrier(
            &mut event_rx,
            &mut queue,
            StartupBarrier {
                done: barrier_rx,
                pending_status: pending_status_queries(),
            },
            &catalog_rx,
        ),
    )
    .await
    .expect("an ended event channel must end the barrier wait");

    assert_eq!(
        reason,
        Some(CloseReason::Transport {
            what: "session event channel closed".to_string(),
        })
    );
    harness.cleanup();
}

/// The same holds once the session is serving: the run loop reports an ended
/// event channel as a transport close, which the manager classifies as a
/// partition rather than a graceful shutdown.
#[tokio::test]
async fn event_channel_end_while_serving_is_a_transport_close() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _driver_events, _dispatch, _link) = harness.peer_session(None, None);
    let (event_tx, event_rx) = mpsc::channel::<SessionEvent>(1);
    drop(event_tx);

    let reason = timeout(Duration::from_secs(30), tokio::spawn(session.run(event_rx)))
        .await
        .expect("an ended event channel must end the session run loop")
        .unwrap();

    assert_eq!(
        reason,
        CloseReason::Transport {
            what: "session event channel closed".to_string(),
        }
    );
    assert_eq!(
        classify_close(&reason, CarrierKind::Tcp),
        SessionCloseClass::Partition
    );
    harness.cleanup();
}

/// A manifest that cannot be serialized refuses the catalog with its own
/// reason, not with a byte-cap violation that reports an invented size.
#[test]
fn manifest_serialization_failure_has_its_own_refusal_reason() {
    let error = serde_json::from_str::<u8>("not a number").unwrap_err();

    let reason = manifest_preflight_outcome(Err(error), "peer-fingerprint")
        .expect_err("a serialization failure must refuse the catalog");

    assert_eq!(
        reason,
        "catalog_local_refusal:translated_manifest_serialization_failed"
    );
}

/// The byte cap still refuses an oversized catalog with its measured size, and
/// a catalog within the cap passes its manifests through.
#[test]
fn manifest_preflight_keeps_the_byte_cap_refusal() {
    let over = CLASS_B_MANIFEST_BYTES_PER_PEER + 1;

    let reason = manifest_preflight_outcome(Ok((over, HashMap::new())), "peer-fingerprint")
        .expect_err("an oversized catalog must be refused");
    assert_eq!(
        reason,
        format!(
            "catalog_local_refusal:dimension=translated_manifest_bytes observed={over} limit={CLASS_B_MANIFEST_BYTES_PER_PEER}"
        )
    );

    let manifests = manifest_preflight_outcome(
        Ok((CLASS_B_MANIFEST_BYTES_PER_PEER, HashMap::new())),
        "peer-fingerprint",
    )
    .expect("a catalog at the cap must pass");
    assert!(manifests.is_empty());
}
