// Connection-manager and session-limiter behaviour that is easy to lose
// without anything else noticing: an outbound dial must survive events that
// produce nothing to act on, a failed final activation scan must say why, and
// an underfunded effect-status list must follow the busy-then-drop policy.

use super::*;
use crate::rdv_control::test_log::CapturedLog;
use tracing::instrument::WithSubscriber;

#[tokio::test]
async fn local_subnet_change_wakes_parked_dial_without_peer_control() {
    use futures_util::FutureExt;

    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
        ..
    } = dormant_relay_test_manager("local-subnet-wakes-dial");
    let (observed, updates) = watch::channel(Vec::new());
    manager.local_subnets = updates;
    let candidates = CandidateSet::default();
    let mut parked = Box::pin(manager.next_connection(&candidates));
    assert!(parked.as_mut().now_or_never().is_none());

    let subnet = fed_core::rdv::PrivateSubnet::new("172.29.252.0".parse().unwrap(), 24).unwrap();
    observed.send_replace(vec![subnet]);
    let wake = parked.as_mut().now_or_never();
    drop(parked);
    assert!(
        matches!(wake, Some(DialAttempt::Retry)),
        "joining a subnet must replan with no inbound connection or peer control"
    );

    manager.backoff = Duration::from_secs(30);
    let dormant = dormant_relay_state(&manager, Instant::now() + Duration::from_secs(90));
    let mut parked = Box::pin(manager.wait_dormant_without_candidates(dormant));
    assert!(parked.as_mut().now_or_never().is_none());
    observed.send_replace(Vec::new());
    let wake = parked.as_mut().now_or_never();
    drop(parked);
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
    assert!(matches!(wake, Some(DormantTransition::Remain(_))));
    assert_eq!(manager.backoff, DIAL_BACKOFF_INITIAL);
}

/// The events that reach `next_connection` while a dial is in flight and
/// carry nothing for the manager to act on.
#[derive(Clone, Copy, Debug)]
enum IdleDialEvent {
    /// An inbound connection's hello failed, so its preparation finished
    /// without a session.
    FailedInboundHello,
    /// The accepted-connection channel closed.
    AcceptedChannelClosed,
}

fn describe_attempt(attempt: &DialAttempt) -> &'static str {
    match attempt {
        DialAttempt::Prepared(_) => "Prepared",
        DialAttempt::Connected(_) => "Connected",
        DialAttempt::Retry => "Retry",
        DialAttempt::Backoff => "Backoff",
        DialAttempt::Shutdown => "Shutdown",
    }
}

/// An outbound dial can be seconds into a connect or handshake. Before the
/// dial was held across loop turns, any event that won the race against it
/// dropped it, even one that yielded nothing, and the next turn redialled from
/// the first candidate. Here the dial's TCP connection is accepted and its
/// Noise handshake held open while the event fires; the original dial must
/// then complete on that same connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_dial_survives_events_that_yield_no_connection() {
    for event in [
        IdleDialEvent::FailedInboundHello,
        IdleDialEvent::AcceptedChannelClosed,
    ] {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            peer_key,
            accepted_tx,
            control_tx: _control_tx,
        } = dormant_relay_test_manager("in-flight-dial-survives");
        let peer_public = peer_key.public();
        let local_key = Arc::clone(&shared.keypair);
        let local_public = local_key.public();

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let candidates = CandidateSet {
            direct: vec![DirectCandidate {
                source: CandidateSource::StaticProfile,
                kind: DirectCandidateKind::StaticProfile,
                provenance: None,
                addr: Some(listener.local_addr().unwrap().to_string()),
            }],
        };

        // An inbound connection whose hello will fail once the test drops the
        // remote half. It is authenticated, so it occupies a preparation slot
        // without suppressing the outbound dial.
        let mut inbound_remote = None;
        if matches!(event, IdleDialEvent::FailedInboundHello) {
            let (mut local_stream, mut remote_stream) = tokio::io::duplex(1 << 16);
            let pinned_peer = [peer_public];
            let (local_noise, remote_noise) = tokio::join!(
                respond(
                    &mut local_stream,
                    std::sync::Arc::new(local_key.clone()),
                    &pinned_peer
                ),
                initiate(
                    &mut remote_stream,
                    std::sync::Arc::new(peer_key.clone()),
                    local_public
                ),
            );
            remote_noise.unwrap();
            manager.start_preparation(RawConnection {
                hub_attempt: TEST_HUB_ATTEMPT,
                stream: Box::new(local_stream),
                noise: local_noise.unwrap(),
                local_attempt_id: None,
                source: CandidateSource::StaticProfile,
                carrier: CarrierKind::Tcp,
                remote_endpoint: RemoteEndpoint::Unknown,
            });
            inbound_remote = Some(remote_stream);
        }
        assert!(
            !manager.dialable_candidates(&candidates).is_empty(),
            "{event:?}: the listener candidate must be dialable"
        );

        let mut dial = tokio::spawn(async move {
            let attempt = manager.next_connection(&candidates).await;
            (manager, attempt)
        });
        let mut accepted = tokio::select! {
            accepted = timeout(Duration::from_secs(30), listener.accept()) => {
                accepted
                    .unwrap_or_else(|_| panic!("{event:?}: the dial never reached the listener"))
                    .unwrap()
                    .0
            }
            finished = &mut dial => {
                let (_, attempt) = finished.unwrap();
                panic!("{event:?}: next_connection returned {} before dialling", describe_attempt(&attempt));
            }
        };

        // The dial now waits for the second Noise message. Fire the event.
        match event {
            IdleDialEvent::FailedInboundHello => drop(inbound_remote.take()),
            IdleDialEvent::AcceptedChannelClosed => drop(accepted_tx),
        }
        // Well inside the dial's handshake budget.
        if let Ok(finished) = timeout(Duration::from_millis(200), &mut dial).await {
            let (_, attempt) = finished.unwrap();
            panic!(
                "{event:?}: the in-flight dial was abandoned; next_connection returned {}",
                describe_attempt(&attempt)
            );
        }

        respond(
            &mut accepted,
            std::sync::Arc::new(peer_key.clone()),
            &[local_public],
        )
        .await
        .expect("the original dial must still be handshaking");
        let (manager, attempt) = timeout(Duration::from_secs(30), &mut dial)
            .await
            .unwrap_or_else(|_| panic!("{event:?}: the held dial did not finish"))
            .unwrap();
        let DialAttempt::Connected(raw) = attempt else {
            panic!(
                "{event:?}: expected the dial's connection, got {}",
                describe_attempt(&attempt)
            );
        };
        assert!(
            raw.local_attempt_id.is_some() && raw.noise.is_initiator(),
            "{event:?}: the connection must be the outbound dial's"
        );
        assert!(
            manager.preparations.is_empty(),
            "{event:?}: the failed inbound hello must have been consumed while the dial ran"
        );

        drop(raw);
        drop(manager);
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
}

#[tokio::test]
async fn startup_watermark_waits_for_recovery_and_never_confirms_poisoned_epoch() {
    for poisoned in [true, false] {
        let (root, store, mut manager, prepared, mut wire, _) =
            first_clean_activation_fixture().await;
        let peer = manager.peer().public_key.fingerprint();
        let epoch = prepared.negotiated.peer_ledger_epoch.clone();
        let sentinel = EffectRef {
            incarnation: store.incarnation().to_owned(),
            seq: 1,
        };
        let prefix = EffectRef {
            incarnation: sentinel.incarnation.clone(),
            seq: 2,
        };
        for effect in [&sentinel, &prefix] {
            store
                .send_log_intent(&peer, INC_B, &epoch, effect, "remote", "mutate")
                .unwrap();
        }
        store
            .send_log_settle(&sentinel, "response", b"recorded")
            .unwrap();
        store.send_log_settle_state(&prefix, "not_sent").unwrap();
        assert_eq!(
            store.send_log_settled_watermark(&peer).unwrap().as_ref(),
            Some(&prefix)
        );
        if poisoned {
            store
                .poison_peer_epoch(&peer, &epoch, "recorded sentinel contradicted")
                .unwrap();
        }

        let (entered_tx, entered_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = oneshot::channel();
        manager.set_before_recovery_wait(entered_tx, resume_rx);
        let activation = tokio::spawn(async move {
            let active = manager
                .activate_prepared_with_recovery(
                    prepared,
                    ActivationRecovery::SynchronousReconnect,
                    None,
                )
                .await;
            (manager, active)
        });
        let guard = Duration::from_secs(30);
        timeout(guard, entered_rx).await.unwrap().unwrap();
        let keepalive = wire.next_frame(guard).await;
        let FedHeader::Keepalive {
            confirmed_watermark,
            ..
        } = keepalive.header
        else {
            panic!(
                "expected keepalive while recovery is paused, got {:?}",
                keepalive.header
            );
        };
        assert_eq!(
            confirmed_watermark, None,
            "startup must not advertise the unreconciled prefix (poisoned={poisoned})"
        );
        let keepalive =
            fed_core::frame::encode_frame(&fed_core::session::keepalive_header(None), &[]).unwrap();
        wire.noise
            .send_chunk(&mut wire.stream, &keepalive)
            .await
            .unwrap();

        resume_tx.send(()).unwrap();
        let query = wire.next_effect_frame(guard).await;
        assert!(matches!(query.header, FedHeader::EffectStatus { effect } if effect == sentinel));
        let header = fed_core::session::effect_status_result_header(
            &sentinel.incarnation,
            sentinel.seq,
            &epoch,
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            false,
            true,
        );
        let reply = fed_core::frame::encode_frame(&header, b"recorded").unwrap();
        wire.noise
            .send_chunk(&mut wire.stream, &reply)
            .await
            .unwrap();

        let (manager, active) = timeout(guard, activation).await.unwrap().unwrap();
        if poisoned {
            assert!(active.is_none());
            timeout(guard, async {
                loop {
                    match wire.next_frame(guard).await.header {
                        FedHeader::Keepalive {
                            confirmed_watermark,
                            ..
                        } => assert_eq!(confirmed_watermark, None),
                        FedHeader::Bye { code, .. } => {
                            assert_eq!(code, "fed_recovery_incomplete");
                            break;
                        }
                        other => panic!("unexpected poisoned startup frame: {other:?}"),
                    }
                }
            })
            .await
            .unwrap();
        } else {
            assert!(active.is_some());
            timeout(guard, async {
                loop {
                    if let FedHeader::Keepalive {
                        confirmed_watermark,
                        ..
                    } = wire.next_frame(guard).await.header
                    {
                        assert_eq!(confirmed_watermark, Some(prefix));
                        break;
                    }
                }
            })
            .await
            .unwrap();
        }
        manager.runtime.shared.shutdown.cancel();
        manager.close_active_for_shutdown(active, None).await;
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
}

/// The other computer lost a change that it had confirmed. Everything is
/// settled, but between computers the session stays closed.
#[tokio::test]
async fn a_contradiction_found_during_recovery_refuses_the_session() {
    let (root, store, mut manager, prepared, mut wire, health) =
        first_clean_activation_fixture().await;
    let peer = manager.peer().public_key.fingerprint();
    let epoch = prepared.negotiated.peer_ledger_epoch.clone();
    let recorded = EffectRef {
        incarnation: store.incarnation().to_owned(),
        seq: 1,
    };
    store
        .send_log_intent(&peer, INC_B, &epoch, &recorded, "remote", "mutate")
        .unwrap();
    store
        .send_log_settle(&recorded, "response", b"recorded")
        .unwrap();
    let activation = tokio::spawn(async move {
        let active = manager
            .activate_prepared_with_recovery(
                prepared,
                ActivationRecovery::SynchronousReconnect,
                None,
            )
            .await;
        (manager, active)
    });
    let guard = Duration::from_secs(30);
    let query = wire.next_effect_frame(guard).await;
    assert!(matches!(query.header, FedHeader::EffectStatus { effect } if effect == recorded));
    let header = fed_core::session::effect_status_result_header(
        &recorded.incarnation,
        recorded.seq,
        &epoch,
        EffectStatusKind::NotFound,
        None,
        false,
        true,
    );
    let reply = fed_core::frame::encode_frame(&header, &[]).unwrap();
    wire.noise
        .send_chunk(&mut wire.stream, &reply)
        .await
        .unwrap();

    let (manager, active) = timeout(guard, activation).await.unwrap().unwrap();
    assert!(active.is_none(), "the session must stay closed");
    assert!(store.is_peer_epoch_poisoned(&peer, &epoch));
    let snapshot = health.snapshot();
    let shown = &snapshot["peers"]["peer"];
    assert_eq!(shown["gate_closed"], true, "{shown}");
    // Recovery itself refused the session, not a later check.
    assert_eq!(
        shown["gate_closed_reason"], "session recovery incomplete",
        "{shown}"
    );
    assert_eq!(shown["poisoned_ledger_epoch"], epoch.as_str(), "{shown}");
    manager.runtime.shared.shutdown.cancel();
    drop(manager);
    drop(store);
    std::fs::remove_dir_all(root).ok();
}

/// This computer takes shorter answers than when it made the change. It can't
/// get this one, but everything else between the two computers has to work.
#[tokio::test]
async fn an_outcome_that_no_longer_fits_does_not_keep_two_computers_apart() {
    let (root, store, mut manager, prepared, mut wire, _health) =
        first_clean_activation_fixture().await;
    let peer = manager.peer().public_key.fingerprint();
    let epoch = prepared.negotiated.peer_ledger_epoch.clone();
    let changes = [1, 2].map(|seq| EffectRef {
        incarnation: store.incarnation().to_owned(),
        seq,
    });
    for change in &changes {
        store
            .send_log_intent(&peer, INC_B, &epoch, change, "remote", "mutate")
            .unwrap();
    }
    let activation = tokio::spawn(async move {
        let recovery = ActivationRecovery::SynchronousReconnect;
        let active = manager
            .activate_prepared_with_recovery(prepared, recovery, None)
            .await;
        (manager, active)
    });
    let guard = Duration::from_secs(30);
    for _ in &changes {
        let FedHeader::EffectStatus { effect } = wire.next_effect_frame(guard).await.header else {
            panic!("expected a question about a change");
        };
        let fits = effect == changes[1];
        let header = fed_core::session::effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            &epoch,
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            !fits,
            true,
        );
        let body: &[u8] = if fits { b"done" } else { b"" };
        let reply = fed_core::frame::encode_frame(&header, body).unwrap();
        wire.noise
            .send_chunk(&mut wire.stream, &reply)
            .await
            .unwrap();
    }

    let (manager, active) = timeout(guard, activation).await.unwrap().unwrap();
    assert!(active.is_some(), "the session must open");
    let state = |change| store.send_log_get(change).unwrap().unwrap().state;
    assert_eq!(state(&changes[0]), "intent");
    assert_eq!(state(&changes[1]), "recorded");
    assert_eq!(store.send_log_settled_watermark(&peer).unwrap(), None);
    manager.runtime.shared.shutdown.cancel();
    manager.close_active_for_shutdown(active, None).await;
    drop(store);
    std::fs::remove_dir_all(root).ok();
}

/// Activation answers a failed final scan with `fed_recovery_incomplete`
/// alone, which names no cause. The store error must reach the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn failed_final_activation_scan_logs_the_store_error() {
    let (root, store, mut manager, prepared, _peer_wire, _health) =
        first_clean_activation_fixture().await;
    let shutdown = manager.runtime.shared.shutdown.clone();
    // The final scan reads through this index by name, so dropping it makes
    // that read, and only that read, fail.
    let db_path = root.join("store.db");
    *manager.before_final_activation_scan.lock().unwrap() = Some(Box::new(move || {
        rusqlite::Connection::open(&db_path)
            .unwrap()
            .execute_batch("DROP INDEX send_log_mutating_unsettled_peer_seq")
            .unwrap();
    }));
    let log = CapturedLog::up_to(tracing::Level::ERROR);

    let active = timeout(
        Duration::from_secs(30),
        manager
            .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
            .with_subscriber(log.dispatch()),
    )
    .await
    .expect("activation did not finish");

    assert!(
        active.is_none(),
        "a failed final scan must refuse activation"
    );
    let text = log.text();
    assert!(
        text.contains("final unsettled send-log scan before activation failed")
            && text.contains("send_log_mutating_unsettled_peer_seq"),
        "the scan's store error must be logged, got: {text}"
    );

    drop(store);
    shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// A panic inside the final scan's blocking closure refuses activation, the
/// same answer as a failed scan, instead of panicking the peer manager. The
/// panic is logged once at ERROR with its message.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn panicked_final_activation_scan_refuses_activation_and_logs_once() {
    let (root, store, mut manager, prepared, _peer_wire, _health) =
        first_clean_activation_fixture().await;
    let shutdown = manager.runtime.shared.shutdown.clone();
    *manager.before_final_activation_scan.lock().unwrap() = Some(Box::new(|| {
        panic!("final scan seam panic");
    }));
    let log = CapturedLog::up_to(tracing::Level::ERROR);

    let active = timeout(
        Duration::from_secs(30),
        manager
            .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
            .with_subscriber(log.dispatch()),
    )
    .await
    .expect("activation did not finish");

    assert!(
        active.is_none(),
        "a panicked final scan must refuse activation"
    );
    let text = log.text();
    assert_eq!(
        text.matches("a blocking task panicked task=\"recovery activation scan\" error=\"final scan seam panic\"")
            .count(),
        1,
        "the panic must be logged once with its message, got: {text}"
    );

    drop(store);
    shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// A list is charged one token per effect, so a bucket can hold tokens yet
/// not enough for the list. Refills that still fall short must not re-arm the
/// busy reply: the list gets one busy answer and is then dropped until the
/// bucket can pay for it.
#[test]
fn underfunded_list_is_busy_once_then_dropped_until_affordable() {
    let mut limiter = EffectStatusLimiter::new();
    let start = Instant::now();
    limiter.last_refill = start;
    limiter.tokens = 0.0;
    assert!(matches!(
        limiter.admit_at(32, start),
        EffectStatusAdmission::Busy
    ));
    // Each step refills 8 tokens (a quarter second at 32 per second), which
    // leaves the bucket able to pay for single queries but not for the list.
    for step in 1..=3u32 {
        let now = start + Duration::from_millis(250) * step;
        assert!(
            matches!(limiter.admit_at(32, now), EffectStatusAdmission::Drop),
            "refill step {step} ({} tokens) must not re-arm the busy reply",
            limiter.tokens
        );
    }
    let affordable = start + Duration::from_secs(1);
    assert!(matches!(
        limiter.admit_at(32, affordable),
        EffectStatusAdmission::Admit
    ));
    assert!(!limiter.rate_limited_once);
}
