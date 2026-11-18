use super::*;

#[tokio::test]
async fn refreshed_call_authority_does_not_adopt_a_replacement_session() {
    let mut harness = Harness::new(&[]).await;
    let (session, _events, _consumer, _link) = harness.peer_session(None, None);
    let captured = harness.admission.authority_snapshot();
    // The runtime admitted the old session before its durable watermark wait.
    // Binding its successor in that interval must not reauthorize the old call.
    let successor = Harness::new(&[]).await;
    let (generation, _, _) = harness
        .admission
        .bind_session(successor.handle.clone(), &successor.negotiated, false)
        .unwrap();
    let budget = ExecutionBudget::new(1);
    assert!(harness
        .admission
        .final_install(generation, &harness.link_handle, &budget, 1));
    let replacement = harness.admission.authority_snapshot();
    assert_ne!(captured.session_generation, replacement.session_generation);
    let dispatch = Arc::new(CountingPureDispatch {
        calls: AtomicUsize::new(0),
    });
    let (out, mut incoming) = mpsc::channel(2);
    let forwarder = Forwarder::with_execution_budget_and_authority(
        Arc::clone(&dispatch),
        Arc::new(RingAdmission::new()),
        Arc::clone(&harness.store),
        harness.peer_fp.clone(),
        budget,
        Duration::from_secs(30),
        false,
        u64::MAX,
        Some(Arc::clone(&harness.admission)),
        new_catalog_watch().subscribe(),
        out,
    );
    let call = |seq, authority_snapshot| InboundCall {
        deferred: None,
        on_behalf_of: None,
        origin: None,
        peer_call_origin_v1: false,
        effect: EffectRef {
            incarnation: INC_B.to_string(),
            seq,
        },
        module: "remote".to_string(),
        surface: CallSurface::Tool,
        mutating: None,
        confirmed_watermark: None,
        peer_mgmt_v1: false,
        authority_snapshot,
        deadline_ms: 5_000,
        framed: false,
        body: br#"{"name":"mutate","arguments":{}}"#.to_vec(),
    };
    let refused = forwarder
        .on_session_call(session.peer(), call(91_101, captured))
        .await;
    assert!(
        refused.is_some(),
        "a superseded session must be refused before dispatch"
    );
    let refused = refused.unwrap();
    assert_eq!(refused.kind, "error");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&refused.body).unwrap()["code"],
        "fed_admission_fenced"
    );
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);

    // Other authority fields still refresh: an unchanged current session can
    // dispatch even if its captured peer-authority generation is now stale.
    assert!(harness
        .admission
        .publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 9)));
    let positive = forwarder
        .on_session_call(session.peer(), call(91_102, replacement))
        .await;
    assert!(
        positive.is_none(),
        "current session must dispatch: {positive:?}"
    );
    let frame = tokio::time::timeout(Duration::from_secs(30), incoming.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.kind, "response");
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
    forwarder.shutdown();
    harness.cleanup();
    successor.cleanup();
}
