// How a serving session closes when its own plumbing ends rather than the
// peer or the transport: an activation that never opened the startup
// barrier, and a session event channel that ends without a `Closed` event.
// Also the health reason for a catalog whose manifests cannot be serialized.

use super::*;

/// An activation that is cancelled or unwinds drops the barrier's sender
/// without sending. Serving admission never opened for that session, so the
/// wait must close it, writing a BYE for the peer, instead of reporting the
/// barrier as passed and going on to serve.
#[tokio::test]
async fn abandoned_startup_barrier_closes_the_session_fenced() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, mut event_rx, dispatch, _link) = harness.peer_session(None, None);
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
    // The peer sends nothing, so the dropped barrier is the only thing the
    // wait can observe until the driver reports that it has closed.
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

/// Queue a 2 MiB reply that the driver can finish writing only once the peer
/// reads, so a bye queued behind it reaches the wire only if the driver is
/// still running when the peer starts reading.
async fn hold_driver_writes(harness: &Harness) {
    harness
        .handle
        .send(OutboundFrame {
            header_json: call_frame_header(INC_B, 1, "response", false, true, false),
            body: vec![0; 2 << 20],
        })
        .await
        .unwrap();
}

/// After giving a run loop that returns early (and so has its driver
/// aborted) time to do so, read as the peer: the code of the first bye, or
/// `None` when the stream ends first.
async fn peer_bye_after_a_pause(harness: &mut Harness) -> Option<String> {
    tokio::time::sleep(Duration::from_millis(500)).await;
    timeout(Duration::from_secs(30), async {
        loop {
            while let Some(frame) = harness.peer_pending.pop_front() {
                if let FedHeader::Bye { code, .. } = frame.header {
                    return Some(code);
                }
            }
            let mut plaintext = Vec::new();
            if harness
                .peer_records
                .recv_chunk(
                    &mut harness.peer_noise,
                    &mut harness.peer_stream,
                    &mut plaintext,
                )
                .await
                .is_err()
            {
                return None;
            }
            let frames = harness.peer_assembler.feed(&plaintext).ok()?;
            harness.peer_pending.extend(frames);
        }
    })
    .await
    .expect("the peer read neither a bye nor the end of the stream")
}

/// A close for an incompatible daemon, found before the first snapshot or
/// later, waits for the driver to report Closed before the run loop returns.
/// The session task aborts the driver as soon as the loop returns, so
/// returning right after queueing the bye could drop it.
#[tokio::test]
async fn incompatible_daemon_bye_is_written_before_the_loop_returns() {
    for later in [false, true] {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let shared = Arc::clone(&session.shared);
        let incompatible = || {
            Some(Err(IncompatibleTerminal {
                message: "wire version mismatch".to_string(),
            }))
        };
        hold_driver_writes(&harness).await;
        if !later {
            shared.catalog_tx.send_replace(incompatible());
        }
        let task = harness.spawn_production_session(session, events);
        if later {
            tokio::time::sleep(Duration::from_millis(100)).await;
            shared.catalog_tx.send_replace(incompatible());
        }
        let bye = peer_bye_after_a_pause(&mut harness).await;
        assert_eq!(
            bye.as_deref(),
            Some(INCOMPATIBLE_DAEMON_BYE),
            "later={later}"
        );
        let reason = timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(reason, CloseReason::LocalBye { ref code } if code == INCOMPATIBLE_DAEMON_BYE),
            "later={later}: {reason:?}"
        );
        harness.cleanup();
    }
}

/// A shutdown while the session waits for its startup barrier writes its
/// bye before the run loop returns.
#[tokio::test]
async fn shutdown_during_the_startup_barrier_writes_its_bye() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_barrier_tx, barrier_rx) = oneshot::channel();
    let (session, events, _dispatch, _link) = harness.peer_session(
        Some(StartupBarrier {
            done: barrier_rx,
            pending_status: pending_status_queries(),
        }),
        None,
    );
    let shared = Arc::clone(&session.shared);
    hold_driver_writes(&harness).await;
    let task = harness.spawn_production_session(session, events);
    tokio::time::sleep(Duration::from_millis(100)).await;
    shared.shutdown.cancel();
    let bye = peer_bye_after_a_pause(&mut harness).await;
    assert_eq!(bye.as_deref(), Some("fed_shutdown"));
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    harness.cleanup();
}

/// A shutdown while a catalog from the startup buffer waits to get its body
/// credit back writes its bye before the run loop returns. The credit stays
/// taken because the driver holds the session's catalog slot for a second
/// catalog whose body is still arriving.
#[tokio::test]
async fn shutdown_during_catalog_credit_reacquire_writes_its_bye() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (barrier_tx, barrier_rx) = oneshot::channel();
    let buffered = Arc::new(Notify::new());
    let buffered_signal = buffered.notified();
    let (session, events, _dispatch, _link) = harness.peer_session(
        Some(StartupBarrier {
            done: barrier_rx,
            pending_status: pending_status_queries(),
        }),
        Some(Arc::clone(&buffered)),
    );
    let shared = Arc::clone(&session.shared);
    let task = harness.spawn_production_session(session, events);
    harness
        .send_catalog(1, provider_catalog_body(Vec::new()))
        .await;
    timeout(Duration::from_secs(30), buffered_signal)
        .await
        .expect("catalog did not enter the startup buffer");
    let second = encode_frame(&catalog_header(2), &provider_catalog_body(Vec::new())).unwrap();
    harness
        .peer_noise
        .send_all(&mut harness.peer_stream, &second[..second.len() - 4])
        .await
        .unwrap();
    // Let the driver take the catalog slot for the second body.
    tokio::time::sleep(Duration::from_millis(100)).await;
    barrier_tx.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    hold_driver_writes(&harness).await;
    shared.shutdown.cancel();
    let bye = peer_bye_after_a_pause(&mut harness).await;
    assert_eq!(bye.as_deref(), Some("fed_shutdown"));
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    harness.cleanup();
}

/// An activation abandoned before the startup barrier opens writes its bye
/// before the run loop returns.
#[tokio::test]
async fn abandoned_startup_barrier_writes_its_bye() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (barrier_tx, barrier_rx) = oneshot::channel::<()>();
    let (session, events, _dispatch, _link) = harness.peer_session(
        Some(StartupBarrier {
            done: barrier_rx,
            pending_status: pending_status_queries(),
        }),
        None,
    );
    hold_driver_writes(&harness).await;
    let task = harness.spawn_production_session(session, events);
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(barrier_tx);
    let bye = peer_bye_after_a_pause(&mut harness).await;
    assert_eq!(bye.as_deref(), Some("fed_admission_fenced"));
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    harness.cleanup();
}
