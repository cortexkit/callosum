use super::*;

#[tokio::test]
async fn written_pure_call_force_cancel_names_lost_effect() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let handler = harness.provider_handler(300_000);
    let generation = handler.provider_generation;
    let request = tokio::spawn(async move {
        handler
            .handle_provider_request(
                CancellationToken::new(),
                CallSurfaceKind::Tool,
                call_body("pure"),
            )
            .await
    });
    // Reading the call from the peer proves transmission without manufacturing
    // the written_on stamp that the force-cancel path must consult.
    let (effect, mutating, _) =
        take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
    assert_eq!(mutating, Some(false));
    assert!(harness.outbound.lock().await[&effect]
        .written_on
        .get()
        .is_some());

    harness.admission.force_cancel_provider(generation);
    let outcome = timeout(Duration::from_secs(30), request)
        .await
        .expect("force-cancel must complete the written pure call promptly")
        .unwrap();
    assert_eq!(
        outcome,
        subc_client_rs::HandlerOutcome::Error {
            code: "fed_partition".to_string(),
            message: format!(
                "re-export provider generation was force-cancelled during drain [effect:{}:{}]",
                effect.incarnation, effect.seq
            ),
        },
        "force-cancel must name the written pure call"
    );
    assert!(harness.outbound.lock().await.is_empty());
    assert!(harness.store.send_log_get(&effect).unwrap().is_none());
    harness.cleanup();
}

#[tokio::test]
async fn unwritten_pure_call_force_cancel_has_no_effect() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let handler = harness.provider_handler(300_000);
    let generation = handler.provider_generation;
    let gate = handler
        .session
        .enter_dormant(Instant::now() + Duration::from_secs(300), 4);
    let request = tokio::spawn(async move {
        handler
            .handle_provider_request(
                CancellationToken::new(),
                CallSurfaceKind::Tool,
                call_body("pure"),
            )
            .await
    });
    // Demand is signalled only after minting the effect and parking its send.
    // This distinguishes an unwritten call from cancellation before admission.
    timeout(Duration::from_secs(30), gate.notified())
        .await
        .expect("pure call must park before provider cancellation");
    let effect = {
        let pending = harness.outbound.lock().await;
        assert_eq!(pending.len(), 1);
        let (effect, outbound) = pending.iter().next().unwrap();
        assert!(outbound.written_on.get().is_none());
        effect.clone()
    };

    harness.admission.force_cancel_provider(generation);
    let outcome = timeout(Duration::from_secs(30), request)
        .await
        .expect("force-cancel must complete the unwritten pure call promptly")
        .unwrap();
    assert_eq!(
        outcome,
        subc_client_rs::HandlerOutcome::Error {
            code: "fed_partition".to_string(),
            message: "re-export provider generation was force-cancelled during drain".to_string(),
        },
        "force-cancel must not name an unwritten pure call"
    );
    assert!(harness.outbound.lock().await.is_empty());
    assert!(harness.store.send_log_get(&effect).unwrap().is_none());
    assert!(harness.no_call_for(Duration::from_millis(25)).await);
    harness.cleanup();
}
