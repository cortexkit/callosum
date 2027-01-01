// What each blocking-pool call site answers when the closure it hands to
// `run_blocking` panics. Every test arms `crate::blocking::fault` (or a
// call site's own test hook) to panic inside the closure, then checks that the
// caller takes its existing fail-closed path instead of panicking. Each test
// also checks the armed panic actually fired, so a renamed label cannot turn
// it into a test of the normal path.

use super::*;
use crate::blocking::fault;

#[tokio::test]
async fn sweep_hello_read_panic_returns_error() {
    let fixture = dormant_relay_test_manager("sweep-hello-read");
    let preparation = fixture.manager.preparation_context();
    assert!(preparation.local_announcement().await.is_ok());
    fault::arm_panic("hello identity read");
    let error = preparation.local_announcement().await.unwrap_err();
    assert_eq!(error.label, "hello identity read");
    assert!(matches!(error.failure, crate::blocking::BlockingFailure::Panicked(_)));
    assert_eq!(fault::pending("hello identity read"), 0);
    assert!(!fixture.shared.shutdown.is_cancelled());
    fixture.shared.shutdown.cancel();
    let root = fixture.root.clone();
    drop((preparation, fixture));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn sweep_roster_commit_panic_fences_peer() {
    let (root, shared) = catalog_test_shared("sweep-roster-commit", vec![]);
    let registry = RendezvousRuntime::new(Arc::clone(&shared), AcceptRouter::new(Arc::clone(&shared.store)));
    let peer = DeviceKeypair::generate().unwrap().public();
    let previous = RosterEntry::local(LocalTrust::Verified, 1);
    shared.store.roster_commit(peer, previous.clone()).unwrap();
    shared.roster.publish(peer, previous.clone());
    let runtime = registry.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    assert!(runtime.admission.new_session_allowed());
    let fired = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&fired);
    *registry.after_roster_commit.lock().unwrap() = Some(Box::new(move || {
        observed.store(true, Ordering::Release);
        panic!("after durable roster commit before publication");
    }));
    assert!(!registry.apply_roster_change(peer, RosterEntry::local(LocalTrust::Verified, 2)).await);
    assert!(fired.load(Ordering::Acquire));
    let durable = shared.store.roster_entry(peer).unwrap().unwrap();
    assert_eq!(durable.roster_version, 2);
    assert_eq!(shared.roster.entry(peer), Some(previous));
    assert!(!runtime.admission.new_session_allowed());
    assert!(runtime.admission.hard_fenced());
    runtime.admission.publish_roster_entry(durable);
    assert!(!runtime.admission.new_session_allowed(), "a later grant must not reopen an indeterminate runtime");
    assert!(!shared.shutdown.is_cancelled(), "a known peer is fenced without stopping unrelated peers");

    // A caller can disappear after the transaction starts. The worker must
    // still prevent new peer sessions if publication panics after the commit.
    let detached_peer = DeviceKeypair::generate().unwrap().public();
    shared.store.roster_commit(detached_peer, RosterEntry::local(LocalTrust::Verified, 1)).unwrap();
    shared.roster.publish(detached_peer, RosterEntry::local(LocalTrust::Verified, 1));
    let detached = registry.add_peer_runtime(peer_for_tombstone_test(detached_peer), PeerOrigin::StaticProfile);
    let (entered, waiting) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    *registry.after_roster_commit.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(30)).unwrap();
        panic!("detached commit before publication");
    }));
    let publisher = registry.clone();
    let caller = tokio::spawn(async move {
        publisher.apply_roster_change(detached_peer, RosterEntry::local(LocalTrust::Verified, 2)).await
    });
    tokio::time::timeout(Duration::from_secs(30), waiting).await.unwrap().unwrap();
    caller.abort();
    let cancelled = caller.await.unwrap_err();
    release.send(()).unwrap();
    assert!(cancelled.is_cancelled());
    async_progress_probe::wait_until(&detached.admission.changed, || detached.admission.publication_failed.load(Ordering::Acquire)).await;
    assert_eq!(shared.store.roster_entry(detached_peer).unwrap().unwrap().roster_version, 2);
    assert!(!detached.admission.new_session_allowed());
    shared.shutdown.cancel();
    drop((detached, runtime, registry, shared));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn sweep_grace_scan_panic_requests_shutdown() {
    let (root, shared) = catalog_test_shared("sweep-grace-scan", vec![]);
    let registry = RendezvousRuntime::new(Arc::clone(&shared), AcceptRouter::new(Arc::clone(&shared.store)));
    registry.sweep_assertion_grace(unix_now_ms()).await;
    assert!(!shared.shutdown.is_cancelled());
    fault::arm_panic("grace sweep read");
    registry.sweep_assertion_grace(unix_now_ms()).await;
    assert_eq!(fault::pending("grace sweep read"), 0);
    assert!(shared.shutdown.is_cancelled());
    drop((registry, shared));
    std::fs::remove_dir_all(root).ok();
}

/// The peer manager's admission reads refuse when their task panics: the
/// tombstone read says tombstoned and the dial check says no. The turn gate says
/// that it doesn't know, which refuses new connections, too, but is no removal.
/// Each read is first run unarmed to show it would admit.
#[tokio::test]
async fn manager_admission_lookups_refuse_when_their_task_panics() {
    let fixture = dormant_relay_test_manager("join-error-admission");
    let manager = &fixture.manager;
    let store = &fixture.shared.store;
    let peer = manager.peer().clone();
    let admission = Arc::clone(&manager.runtime.admission);
    store
        .roster_commit(peer.public_key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();

    assert!(!ConnectionManager::is_tombstoned_async(store, &peer, &admission).await);
    assert_eq!(
        manager.turn_gate_async().await,
        TurnGate::Membership(PeerMembershipStatus::Allowed)
    );
    assert!(ConnectionManager::dial_admitted_async(store, peer.public_key, &admission).await);

    fault::arm_panic("manager tombstone lookup");
    assert!(ConnectionManager::is_tombstoned_async(store, &peer, &admission).await);
    fault::arm_panic("manager turn gate lookup");
    assert_eq!(manager.turn_gate_async().await, TurnGate::Unreadable);
    store.fault_hooks().arm(FaultPoint::RosterRead);
    assert_eq!(manager.turn_gate_async().await, TurnGate::Unreadable);
    fault::arm_panic("dial admission lookup");
    assert!(!ConnectionManager::dial_admitted_async(store, peer.public_key, &admission).await);
    for label in [
        "manager tombstone lookup",
        "manager turn gate lookup",
        "dial admission lookup",
    ] {
        assert_eq!(fault::pending(label), 0, "{label} never reached run_blocking");
    }

    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(&fixture.root).ok();
}

/// The activation reads choose the cautious recovery when their task panics:
/// the send log counts as unsettled and the recorded sentinel as present.
#[tokio::test]
async fn activation_reads_assume_unsettled_state_when_their_task_panics() {
    let fixture = dormant_relay_test_manager("join-error-activation-reads");
    let manager = &fixture.manager;
    let peer_fp = manager.peer().public_key.fingerprint();

    assert!(!manager.has_unsettled_for_peer(&peer_fp).await.unwrap());
    assert!(
        !manager
            .recorded_sentinel_present_for_activation_async(&peer_fp, "epoch")
            .await
    );

    fault::arm_panic("unsettled send-log read");
    assert!(manager.has_unsettled_for_peer(&peer_fp).await.unwrap());
    fault::arm_panic("sentinel send-log read");
    assert!(
        manager
            .recorded_sentinel_present_for_activation_async(&peer_fp, "epoch")
            .await
    );
    assert_eq!(fault::pending("unsettled send-log read"), 0);
    assert_eq!(fault::pending("sentinel send-log read"), 0);

    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(&fixture.root).ok();
}

/// A panic while applying a call's confirmed ranges leaves the ledger in an
/// unknown state and drops the dispatch guard. The session must close with
/// `fed_admission_fenced`, and the call must never reach the forwarder.
#[tokio::test]
async fn panicked_call_confirmation_closes_the_session_without_dispatch() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]).await;
    let effect = EffectRef {
        incarnation: INC_B.to_string(),
        seq: 31,
    };
    let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    let mut frame = inbound_call_frame(
        effect.clone(),
        "remote",
        true,
        EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        },
    );
    let FedHeader::Call {
        confirmed_effects, ..
    } = &mut frame.header
    else {
        unreachable!("inbound_call_frame builds a call");
    };
    *confirmed_effects = Some(vec![fed_core::frame::ConfirmedRange {
        incarnation: INC_B.to_string(),
        from: 1,
        to: 1,
    }]);

    fault::arm_panic("call confirmation");
    let state = session
        .on_frame(frame, &forwarder, &retention, &mut incoming)
        .await;
    assert_eq!(fault::pending("call confirmation"), 0);
    assert_eq!(state, PeerSessionState::Closing);
    harness
        .wait_for_peer_bye("fed_admission_fenced", Duration::from_secs(30))
        .await;
    assert_eq!(
        harness
            .store
            .ledger_lookup(&harness.peer_fp, &effect)
            .unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: true
        },
        "the call must not be admitted after its confirmation unit panicked"
    );

    forwarder.shutdown();
    harness.cleanup();
}

/// A panic while applying a keepalive's confirmations is logged and skipped,
/// as a failed store apply is: the session stays active.
#[tokio::test]
async fn panicked_keepalive_confirmation_keeps_the_session_active() {
    // Confirmed ranges on a keepalive need effects-v2.
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]).await;
    let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    let event = SessionEvent::Keepalive {
        confirmed_watermark: None,
        confirmed_effects: Some(vec![fed_core::frame::ConfirmedRange {
            incarnation: INC_B.to_string(),
            from: 1,
            to: 1,
        }]),
    };
    let mut state = PeerSessionState::Active;

    fault::arm_panic("keepalive confirmation");
    let closed = session
        .handle_session_event(
            Some(event),
            &forwarder,
            &retention,
            &mut incoming,
            &mut state,
            None,
        )
        .await;
    assert_eq!(fault::pending("keepalive confirmation"), 0);
    assert!(closed.is_none(), "the session must not close: {closed:?}");
    assert_eq!(state, PeerSessionState::Active);

    forwarder.shutdown();
    harness.cleanup();
}

/// A panic while minting a mutating call's effect id answers the same
/// not-sent `fed_internal` refusal as a store error: no send-log row exists
/// yet and nothing reaches the wire.
#[tokio::test]
async fn panicked_effect_sequence_mint_answers_not_sent() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let _pump = harness.spawn_origin_pump();
    let handler = harness.handler(true, 300_000);

    fault::arm_panic("effect sequence");
    let outcome = handler
        .handle_request(CancellationToken::new(), call_body("mutate"))
        .await;
    assert_eq!(fault::pending("effect sequence"), 0);
    assert_eq!(
        outcome,
        subc_client_rs::HandlerOutcome::Error {
            code: "fed_internal".to_string(),
            message: "effect id mint failed".to_string(),
        }
    );
    assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
    assert!(harness.store.send_log_unsettled().unwrap().is_empty());
    harness.cleanup();
}

/// Releasing more startup bytes than are retained is an accounting bug, but
/// it runs from `StartupEventQueue::drop`, so it must saturate at zero
/// rather than panic.
#[test]
fn startup_buffer_release_underflow_saturates_instead_of_panicking() {
    let budget = StartupBufferBudget::new(100);
    assert!(budget.try_reserve(10));
    budget.release(25);
    assert_eq!(budget.retained_body_bytes(), 0);
    assert!(budget.try_reserve(100));
}

/// A session that is being replaced no longer handles pairing messages. One that was
/// already on its way is dropped; otherwise calls on that session would be cut off.
#[tokio::test]
async fn a_late_pairing_message_does_not_end_a_session_that_is_being_replaced() {
    use fed_core::{approval_key::OwnAppFrame, introduce};
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]).await;
    let (mut session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    let messages = || {
        [
            FedHeader::OwnAppKey(OwnAppFrame::Key(None)),
            FedHeader::Introduce(introduce::Frame::Links(Vec::new())),
        ]
        .map(|header| FedFrame {
            header,
            body: Vec::new(),
        })
    };
    let replaced = CancellationToken::new();
    replaced.cancel();
    session.pairing_ended = Some(replaced);
    for frame in messages() {
        let state = session
            .on_frame(frame, &forwarder, &retention, &mut incoming)
            .await;
        assert_eq!(state, PeerSessionState::Active);
    }
    session.pairing_ended = Some(CancellationToken::new());
    let [frame, _] = messages();
    let state = session
        .on_frame(frame, &forwarder, &retention, &mut incoming)
        .await;
    assert_eq!(state, PeerSessionState::Closing);
}
