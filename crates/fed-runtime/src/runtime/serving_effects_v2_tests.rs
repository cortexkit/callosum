
#[allow(unused_macros)]
macro_rules! serving_effects_v2_tests {
    () => {
fn list_effect(seq: u64) -> EffectRef {
    EffectRef {
        incarnation: "11111111-1111-4111-8111-111111111111".into(),
        seq,
    }
}

#[test]
fn list_limiter_debits_atomically_and_keeps_saturation_separate() {
    let mut limiter = EffectStatusLimiter::new();
    let now = Instant::now();
    limiter.last_refill = now;
    limiter.tokens = 15.0;
    assert!(matches!(
        limiter.admit_at(16, now),
        EffectStatusAdmission::Busy
    ));
    assert_eq!(limiter.tokens, 15.0);
    assert_eq!(limiter.outstanding, 0);
    assert!(matches!(
        limiter.admit_at(15, now),
        EffectStatusAdmission::Admit
    ));
    assert_eq!(limiter.tokens, 0.0);
    assert_eq!(limiter.outstanding, 1);
    limiter.finish();
    limiter.tokens = 32.0;
    assert!(matches!(
        limiter.admit_at(32, now),
        EffectStatusAdmission::Admit
    ));
    assert_eq!(limiter.tokens, 0.0);
    limiter.finish();
    assert!(matches!(
        limiter.admit_at(1, now),
        EffectStatusAdmission::Busy
    ));
    assert!(matches!(
        limiter.admit_at(1, now),
        EffectStatusAdmission::Drop
    ));
    limiter.tokens = 0.5;
    limiter.rate_limited_once = false;
    assert!(matches!(
        limiter.admit_at(1, now),
        EffectStatusAdmission::Busy
    ));
    assert_eq!(limiter.tokens, 0.5);
    // A list the bucket cannot pay for follows the same busy-then-drop policy
    // as a single query, even though the bucket holds more than one token.
    limiter.tokens = 31.0;
    limiter.rate_limited_once = false;
    assert!(matches!(
        limiter.admit_at(32, now),
        EffectStatusAdmission::Busy
    ));
    assert!(
        matches!(limiter.admit_at(32, now), EffectStatusAdmission::Drop),
        "a list the bucket cannot pay for must not re-arm the busy reply"
    );
    assert_eq!(limiter.tokens, 31.0);
    limiter.outstanding = EFFECT_STATUS_CONCURRENT_LIMIT;
    limiter.rate_limited_once = false;
    assert!(matches!(
        limiter.admit_at(1, now),
        EffectStatusAdmission::Busy
    ));
    assert!(matches!(
        limiter.admit_at(32, now),
        EffectStatusAdmission::Busy
    ));
    assert!(!limiter.rate_limited_once);
    assert_eq!(limiter.tokens, 31.0);
}

#[tokio::test]
async fn list_replies_release_slots_and_debit_by_item_count() {
    let mut harness = Harness::new(&[
        fed_core::session::FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_EFFECTS_V2,
    ])
    .await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    for query_id in 0..16 {
        session
            .on_effect_status_list(query_id, vec![list_effect(query_id)])
            .await;
        let frame = harness.next_peer_non_keepalive().await;
        assert!(
            matches!(frame.header, FedHeader::EffectStatusListResult { query_id: id, busy: false, .. } if id == query_id)
        );
        timeout(Duration::from_secs(30), async {
            while session.effect_status_limiter.lock().await.outstanding != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("list reply releases its slot");
    }
    session.on_effect_status(list_effect(100)).await;
    assert!(matches!(
        harness.next_peer_non_keepalive().await.header,
        FedHeader::EffectStatusResult {
            status: EffectStatusKind::NotFound,
            ..
        }
    ));
    timeout(Duration::from_secs(30), async {
        while session.effect_status_limiter.lock().await.outstanding != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("effect-status reply did not release its outstanding slot");
    {
        let mut limiter = session.effect_status_limiter.lock().await;
        limiter.tokens = 32.0;
        limiter.last_refill = Instant::now();
    }
    let effects = (0..32).map(list_effect).collect::<Vec<_>>();
    session.on_effect_status_list(50, effects.clone()).await;
    let frame = harness.next_peer_non_keepalive().await;
    assert!(
        matches!(frame.header, FedHeader::EffectStatusListResult { query_id: 50, busy: false, ref items, .. } if items.iter().map(|item| &item.effect).eq(effects.iter()))
    );
    // The limiter refills on the real clock (32 tokens a second), so a further
    // query can be admitted again if the host is slow enough between here and
    // its admission. Read the debit straight from the limiter instead: its
    // tokens only change when a query is admitted, and the 32-token cap means
    // the list's own admission refilled to exactly 32 before it debited.
    assert_eq!(
        session.effect_status_limiter.lock().await.tokens,
        0.0,
        "a 32-item list must debit one token per item"
    );
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn list_lookup_failure_is_one_empty_busy_reply() {
    let mut harness = Harness::new(&[
        fed_core::session::FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_EFFECTS_V2,
    ])
    .await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    session
        .test_effect_status_lookup_panics
        .store(true, Ordering::SeqCst);
    session
        .on_effect_status_list(72, vec![list_effect(1), list_effect(2)])
        .await;
    let frame = harness.next_peer_non_keepalive().await;
    assert!(frame.body.is_empty());
    assert!(
        matches!(frame.header, FedHeader::EffectStatusListResult { query_id: 72, busy: true, items, ledger_epoch } if items.is_empty() && !ledger_epoch.is_empty())
    );
    timeout(Duration::from_secs(30), async {
        while session.effect_status_limiter.lock().await.outstanding != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("effect-status reply did not release its outstanding slot");
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn list_capability_and_outstanding_id_gate_before_admission() {
    for features in [
        vec![fed_core::session::FEATURE_EFFECTS_V2],
        vec![fed_core::session::FEATURE_EFFECTS_V1],
        vec![],
    ] {
        let mut harness = Harness::new(&features).await;
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        let frame = FedFrame {
            header: FedHeader::EffectStatusList {
                query_id: 0,
                effects: vec![list_effect(0)],
            },
            body: vec![],
        };
        let before = session.effect_status_limiter.lock().await.tokens;
        assert_eq!(
            session
                .on_frame(frame, &forwarder, &retention, &mut incoming)
                .await,
            PeerSessionState::Closing
        );
        let limiter = session.effect_status_limiter.lock().await;
        assert_eq!(limiter.tokens, before);
        assert_eq!(limiter.outstanding, 0);
        drop(limiter);
        assert!(
            matches!(harness.next_peer_non_keepalive().await.header, FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation")
        );
        drop(session);
        harness.cleanup();
    }
    let mut harness = Harness::new(&[
        fed_core::session::FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_EFFECTS_V2,
    ])
    .await;
    let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    let list = |query_id| FedFrame {
        header: FedHeader::EffectStatusList {
            query_id,
            effects: vec![list_effect(0)],
        },
        body: vec![],
    };
    assert_eq!(
        session
            .on_frame(list(0), &forwarder, &retention, &mut incoming)
            .await,
        PeerSessionState::Active
    );
    assert!(matches!(
        harness.next_peer_non_keepalive().await.header,
        FedHeader::EffectStatusListResult {
            query_id: 0,
            busy: false,
            ..
        }
    ));
    timeout(Duration::from_secs(30), async {
        while session.pending_list_ids.lock().await.contains(&0) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("effect-status list reply did not release its pending query id");
    assert_eq!(
        session
            .on_frame(list(0), &forwarder, &retention, &mut incoming)
            .await,
        PeerSessionState::Active
    );
    assert!(matches!(
        harness.next_peer_non_keepalive().await.header,
        FedHeader::EffectStatusListResult {
            query_id: 0,
            busy: false,
            ..
        }
    ));
    timeout(Duration::from_secs(30), async {
        while session.pending_list_ids.lock().await.contains(&0) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("effect-status list reply did not release its pending query id");
    session.pending_list_ids.lock().await.insert(0);
    let before = session.effect_status_limiter.lock().await.tokens;
    assert_eq!(
        session
            .on_frame(list(0), &forwarder, &retention, &mut incoming)
            .await,
        PeerSessionState::Closing
    );
    assert_eq!(session.effect_status_limiter.lock().await.tokens, before);
    assert!(
        matches!(harness.next_peer_non_keepalive().await.header, FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation")
    );
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn unnegotiated_confirmed_result_and_list_result_close_before_pending_lookup() {
    let mut harness = Harness::new(&[fed_core::session::FEATURE_EFFECTS_V1]).await;
    let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    let result = FedFrame {
        header: FedHeader::EffectStatusResult {
            effect: list_effect(0),
            status: EffectStatusKind::Confirmed,
            k: None,
            body_omitted: false,
            ledger_complete: true,
            running: false,
            ledger_epoch: "epoch".into(),
        },
        body: vec![],
    };
    assert_eq!(
        session
            .on_frame(result, &forwarder, &retention, &mut incoming)
            .await,
        PeerSessionState::Closing
    );
    assert!(
        matches!(harness.next_peer_non_keepalive().await.header, FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation")
    );
    let list_result = FedFrame {
        header: FedHeader::EffectStatusListResult {
            query_id: 0,
            ledger_epoch: "epoch".into(),
            busy: true,
            items: vec![],
        },
        body: vec![],
    };
    assert_eq!(
        session
            .on_frame(list_result, &forwarder, &retention, &mut incoming)
            .await,
        PeerSessionState::Closing
    );
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn keepalive_confirmations_require_v2_and_admission() {
    let range = fed_core::frame::ConfirmedRange {
        incarnation: list_effect(1).incarnation,
        from: 1,
        to: 2,
    };
    for features in [
        vec![fed_core::session::FEATURE_EFFECTS_V1],
        vec![
            fed_core::session::FEATURE_EFFECTS_V1,
            fed_core::session::FEATURE_EFFECTS_V2,
        ],
    ] {
        let mut harness = Harness::new(&features).await;
        let recorded = list_effect(2);
        harness
            .store
            .ledger_admit_typed(&harness.peer_fp, &recorded, 4096, fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER, fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER, 0, None, &mut || true)
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        harness
            .store
            .ledger_record(&harness.peer_fp, &recorded, "response", b"ok", false, 0)
            .unwrap();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        let mut state = PeerSessionState::Active;
        let event = || {
            Some(SessionEvent::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: Some(vec![range.clone()]),
            })
        };
        let close = session
            .handle_session_event(
                event(),
                &forwarder,
                &retention,
                &mut incoming,
                &mut state,
                None,
            )
            .await;
        if features.len() == 1 {
            assert!(close.is_none());
            assert_eq!(state, PeerSessionState::Closing);
            assert!(
                matches!(harness.next_peer_non_keepalive().await.header, FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation")
            );
        } else {
            assert!(close.is_none());
            assert_eq!(state, PeerSessionState::Active);
            harness
                .store
                .ledger_prune_due(&harness.peer_fp, 100, 100)
                .unwrap();
            assert_eq!(
                harness
                    .store
                    .ledger_lookup_capped(&harness.peer_fp, &recorded, 4096)
                    .unwrap(),
                CappedLedgerAnswer::Confirmed
            );
        }
        drop(session);
        harness.cleanup();
    }

    // On a session without effects-v2 the field's presence is the violation,
    // not its contents: an empty `confirmed_effects` array closes the session
    // the same way a populated one does (fed-wire §6).
    let mut harness = Harness::new(&[fed_core::session::FEATURE_EFFECTS_V1]).await;
    let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    let mut state = PeerSessionState::Active;
    let close = session
        .handle_session_event(
            Some(SessionEvent::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: Some(vec![]),
            }),
            &forwarder,
            &retention,
            &mut incoming,
            &mut state,
            None,
        )
        .await;
    assert!(close.is_none());
    assert_eq!(state, PeerSessionState::Closing);
    assert!(
        matches!(harness.next_peer_non_keepalive().await.header, FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation")
    );
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn list_refusal_is_whole_reply_and_drop_is_silent() {
    let mut harness = Harness::new(&[
        fed_core::session::FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_EFFECTS_V2,
    ])
    .await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    {
        let mut limiter = session.effect_status_limiter.lock().await;
        limiter.tokens = 15.0;
        limiter.last_refill = Instant::now();
    }
    session
        .on_effect_status_list(91, (0..16).map(list_effect).collect())
        .await;
    let frame = harness.next_peer_non_keepalive().await;
    assert!(frame.body.is_empty());
    assert!(
        matches!(frame.header, FedHeader::EffectStatusListResult { query_id: 91, busy: true, items, ref ledger_epoch } if items.is_empty() && !ledger_epoch.is_empty())
    );
    session
        .on_effect_status_list(92, (0..15).map(list_effect).collect())
        .await;
    assert!(
        matches!(harness.next_peer_non_keepalive().await.header, FedHeader::EffectStatusListResult { query_id: 92, busy: false, ref items, .. } if items.len() == 15)
    );
    timeout(Duration::from_secs(30), async {
        while session.effect_status_limiter.lock().await.outstanding != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("effect-status reply did not release its outstanding slot");
    {
        let mut limiter = session.effect_status_limiter.lock().await;
        limiter.tokens = 0.5;
        limiter.rate_limited_once = false;
        limiter.last_refill = Instant::now();
    }
    session
        .on_effect_status_list(93, vec![list_effect(0)])
        .await;
    assert!(matches!(
        harness.next_peer_non_keepalive().await.header,
        FedHeader::EffectStatusListResult {
            query_id: 93,
            busy: true,
            ..
        }
    ));
    session
        .on_effect_status_list(94, vec![list_effect(0)])
        .await;
    assert!(
        timeout(Duration::from_millis(50), harness.next_peer_non_keepalive())
            .await
            .is_err()
    );
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn unsolicited_v2_list_result_is_ignored_and_keepalive_still_arrives() {
    let mut harness = Harness::new(&[
        fed_core::session::FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_EFFECTS_V2,
    ])
    .await;
    let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    let frame = FedFrame {
        header: FedHeader::EffectStatusListResult {
            query_id: 987,
            ledger_epoch: "epoch".into(),
            busy: true,
            items: vec![],
        },
        body: vec![],
    };
    assert_eq!(
        session
            .on_frame(frame, &forwarder, &retention, &mut incoming)
            .await,
        PeerSessionState::Active
    );
    assert!(session.link.pending_status.lock().await.is_empty());
    let mut state = PeerSessionState::Active;
    assert!(session
        .handle_session_event(
            Some(SessionEvent::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: Some(vec![])
            }),
            &forwarder,
            &retention,
            &mut incoming,
            &mut state,
            None
        )
        .await
        .is_none());
    assert_eq!(state, PeerSessionState::Active);
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn one_corrupt_list_item_discards_all_partial_answers() {
    let mut harness = Harness::new(&[
        fed_core::session::FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_EFFECTS_V2,
    ])
    .await;
    let first = list_effect(1);
    let corrupt = list_effect(2);
    for effect in [&first, &corrupt] {
        harness
            .store
            .ledger_admit_typed(&harness.peer_fp, effect, 4096, fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER, fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER, 0, None, &mut || true)
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        harness
            .store
            .ledger_record(&harness.peer_fp, effect, "response", b"ok", false, 0)
            .unwrap();
    }
    let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    conn.execute(
        "UPDATE dedup_ledger SET outcome_body = 'not-a-blob' WHERE peer_fp = ?1 AND seq = ?2",
        rusqlite::params![harness.peer_fp, 2],
    )
    .unwrap();
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    session
        .on_effect_status_list(77, vec![first, corrupt])
        .await;
    let frame = harness.next_peer_non_keepalive().await;
    assert!(frame.body.is_empty());
    assert!(
        matches!(frame.header, FedHeader::EffectStatusListResult { query_id: 77, busy: true, items, .. } if items.is_empty())
    );
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn call_confirmations_are_gated_before_watermark_and_dispatch() {
    let watermark = EffectRef { incarnation: "22222222-2222-4222-8222-222222222222".into(), seq: 2 };
    for features in [vec![fed_core::session::FEATURE_EFFECTS_V1], vec![fed_core::session::FEATURE_EFFECTS_V1, fed_core::session::FEATURE_EFFECTS_V2]] {
        let mut harness = Harness::new(&features).await;
        let recorded = EffectRef { incarnation: INC_B.into(), seq: 1 };
        harness.store.ledger_admit_typed(&harness.peer_fp, &recorded, 4096, fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER, fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER, 0, None, &mut || true)
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit)).unwrap();
        harness.store.ledger_record(&harness.peer_fp, &recorded, "response", b"ok", false, 0).unwrap();
        // A watermark is recorded only for an incarnation with ledger state, so
        // give the watermark's incarnation some; the gate is what keeps it out.
        harness.store.ledger_meta_set(&harness.peer_fp, &watermark.incarnation, &crate::store::LedgerMeta::default()).unwrap();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        let mut frame = inbound_call_frame(EffectRef { incarnation: INC_B.into(), seq: 3 }, "remote", false, watermark.clone());
        if let FedHeader::Call { confirmed_effects, .. } = &mut frame.header {
            *confirmed_effects = Some(vec![fed_core::frame::ConfirmedRange { incarnation: INC_B.into(), from: 1, to: 1 }]);
        }
        let state = session.on_frame(frame, &forwarder, &retention, &mut incoming).await;
        if features.len() == 1 {
            assert_eq!(state, PeerSessionState::Closing);
            assert_eq!(harness.store.ledger_meta_get(&harness.peer_fp, &watermark.incarnation).unwrap().map(|meta| meta.confirmed_watermark_seq).flatten(), None);
            assert!(matches!(harness.next_peer_non_keepalive().await.header, FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation"));
        } else {
            assert_eq!(state, PeerSessionState::Active);
            assert_eq!(harness.store.ledger_meta_get(&harness.peer_fp, &watermark.incarnation).unwrap().map(|meta| meta.confirmed_watermark_seq).flatten(), Some(2));
        }
        harness.store.ledger_prune_due(&harness.peer_fp, 100, 100).unwrap();
        let answer = harness.store.ledger_lookup_capped(&harness.peer_fp, &recorded, 4096).unwrap();
        if features.len() == 1 {
            assert_ne!(answer, CappedLedgerAnswer::Confirmed);
        } else {
            assert_eq!(answer, CappedLedgerAnswer::Confirmed);
        }
        forwarder.shutdown();
        drop(session);
        harness.cleanup();
    }
}

/// A keepalive whose confirmations arrive after serving admission closed
/// leaves them unapplied and closes the session the way a call does: it
/// queues `bye fed_admission_fenced` and keeps the session loop running, so
/// the bye is written. A close already under way keeps its own bye.
#[tokio::test]
async fn keepalive_confirmations_after_admission_closed_close_with_a_bye() {
    let watermark = EffectRef { incarnation: "22222222-2222-4222-8222-222222222222".into(), seq: 2 };
    for close_in_progress in [false, true] {
        let mut harness = Harness::new(&[fed_core::session::FEATURE_EFFECTS_V1]).await;
        // A watermark is recorded only for an incarnation with ledger state, so
        // give the watermark's incarnation some; closed admission is what
        // must keep it out.
        harness.store.ledger_meta_set(&harness.peer_fp, &watermark.incarnation, &crate::store::LedgerMeta::default()).unwrap();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        session.link.admission.close_session_admission("graceful close in progress");
        if close_in_progress {
            session.handle.bye("fed_shutdown").await.unwrap();
        }
        let mut state = PeerSessionState::Active;
        let close = session
            .handle_session_event(
                Some(SessionEvent::Keepalive {
                    confirmed_watermark: Some(watermark.clone()),
                    confirmed_effects: None,
                }),
                &forwarder,
                &retention,
                &mut incoming,
                &mut state,
                None,
            )
            .await;
        assert!(close.is_none(), "the keepalive ended the session loop at once: {close:?}");
        assert_eq!(state, PeerSessionState::Closing);
        assert_eq!(
            harness.store.ledger_meta_get(&harness.peer_fp, &watermark.incarnation).unwrap().and_then(|meta| meta.confirmed_watermark_seq),
            None,
            "confirmations were applied under closed admission"
        );
        let expected = if close_in_progress { "fed_shutdown" } else { "fed_admission_fenced" };
        let frame = harness.next_peer_non_keepalive().await;
        assert!(
            matches!(&frame.header, FedHeader::Bye { code, .. } if code == expected),
            "close_in_progress={close_in_progress}: the peer received {:?}",
            frame.header
        );
        forwarder.shutdown();
        drop(session);
        harness.cleanup();
    }
}
/// A rotation notice that reaches a session already closing is dropped like
/// the session's other late events: no rotation is announced to the
/// connection manager, so no drain starts for a session that is ending anyway.
#[tokio::test]
async fn rotation_notice_reaching_a_closing_session_is_ignored() {
    let mut harness = Harness::new(&[fed_core::session::FEATURE_EFFECTS_V1]).await;
    let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
    let (notice_tx, mut notices) = mpsc::channel(1);
    let mut state = PeerSessionState::Closing;
    let close = session
        .handle_session_event(
            Some(SessionEvent::RekeyDue {
                triggered_at: tokio::time::Instant::now(),
            }),
            &forwarder,
            &retention,
            &mut incoming,
            &mut state,
            Some(&notice_tx),
        )
        .await;
    assert!(close.is_none());
    assert!(notices.try_recv().is_err(), "a closing session announced a rotation");
    forwarder.shutdown();
    drop(session);
    harness.cleanup();
}
    };
}
