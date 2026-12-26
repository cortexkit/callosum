use super::*;

#[test]
fn unchanged_guard_drop_does_not_republish_a_stale_open_gate() {
    let (health, admission) = open_health_authority();
    let guard = admission.mint_guard(0);
    // Model a newer health publication arriving before an unchanged guard drops.
    admission.mirror_gate(&MutationGateState::Closed("newer closure".into()));
    drop(guard);
    assert_eq!(health.snapshot()["peers"]["probe"]["gate_closed"], true);
}

#[tokio::test]
async fn roster_generation_exhaustion_wakes_both_authority_observers() {
    for downgrade in [false, true] {
        let (health, admission) = open_health_authority();
        admission.state.lock().unwrap().authority_generation = u64::MAX;
        let changed = admission.changed.notified();
        let catalog = admission.catalog_authority_changed.notified();
        tokio::pin!(changed, catalog);
        assert!(futures_util::poll!(changed.as_mut()).is_pending());
        assert!(futures_util::poll!(catalog.as_mut()).is_pending());
        let published = if downgrade {
            admission.publish_roster_downgrade(RosterEntry::local(LocalTrust::Pending, 2))
        } else {
            admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 2))
        };
        assert!(!published);
        assert!(futures_util::poll!(changed).is_ready());
        assert!(futures_util::poll!(catalog).is_ready());
        assert_eq!(health.snapshot()["peers"]["probe"]["gate_closed"], true);
    }
}

#[tokio::test]
async fn rotation_without_a_generation_preserves_unwritten_pure_calls() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, _, _, _) = harness.peer_session(None, None);
    session.link.session.clear();
    let effect = EffectRef {
        incarnation: "pure".into(),
        seq: 1,
    };
    let (tx, mut rx) = oneshot::channel();
    session.link.outbound.lock().await.insert(
        effect.clone(),
        OutboundEffect {
            peer_fp: harness.peer_fp.clone(),
            reply: tx,
            mutating: false,
            written_on: Arc::new(std::sync::OnceLock::new()),
            caller: None,
        },
    );
    session.link.complete_rotation().await;
    assert!(matches!(
        rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(session.link.outbound.lock().await.remove(&effect).is_some());
    harness.cleanup();
}

async fn exercise_compaction_failure(panic_after_store: bool) {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let mut effects = Vec::new();
    for (seq, epoch) in [(91_001, "a-broken"), (91_002, "b-healthy")] {
        let effect = EffectRef {
            incarnation: harness.store.incarnation().into(),
            seq,
        };
        harness
            .store
            .send_log_intent(&harness.peer_fp, "peer", epoch, &effect, "mod", "op")
            .unwrap();
        harness
            .store
            .send_log_settle(&effect, "response", b"retained")
            .unwrap();
        harness
            .store
            .age_send_log_settlement_for_test(&effect, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        harness.admission.record_origin_terminal(&effect, 8);
        effects.push(effect);
    }
    {
        let mut state = harness.admission.state.lock().unwrap();
        state.origin_send_log.drained = true;
        state.origin_send_log.recovery_bytes = 12;
    }
    if panic_after_store {
        let (entered, _) = oneshot::channel();
        let (release, receiver) = std::sync::mpsc::channel();
        harness
            .admission
            .pause_after_compaction_store(entered, receiver);
        drop(release);
    } else {
        let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
        conn.execute(
            "UPDATE send_log SET body_digest = ?1 WHERE seq = ?2",
            rusqlite::params![vec![0_u8], effects[0].seq as i64],
        )
        .unwrap();
        drop(conn);
    }
    assert!(
        !run_origin_compaction_pass(&harness.store, &harness.peer_fp, &harness.admission).await
    );
    assert_eq!(
        harness
            .store
            .send_log_get(&effects[0])
            .unwrap()
            .unwrap()
            .body_compacted,
        panic_after_store
    );
    assert!(
        harness
            .store
            .send_log_get(&effects[1])
            .unwrap()
            .unwrap()
            .body_compacted
    );
    assert_eq!(origin_recorded_body_bytes(&harness.admission), 8);
    assert!(
        !harness
            .admission
            .state
            .lock()
            .unwrap()
            .origin_send_log
            .drained,
        "successful partial release must recover capacity"
    );
    harness.cleanup();
}

#[tokio::test]
async fn compaction_failure_does_not_starve_a_later_epoch() {
    exercise_compaction_failure(false).await;
}

#[tokio::test]
async fn compaction_join_failure_does_not_starve_a_later_epoch() {
    exercise_compaction_failure(true).await;
}
