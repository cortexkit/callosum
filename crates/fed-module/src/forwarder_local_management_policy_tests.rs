use super::*;

#[tokio::test]
async fn fed_effect_status_never_federates_even_when_exposed() {
    let profile = profile_with_expose(
        r#"{ "module": "callosum", "operation": "fed.effect_status" }"#,
    );
    let peer = &profile.peers[0];
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response { body: vec![], binary: false }));
    let (store, dir) = temp_store("never-federate-effect-status");
    let (forwarder, mut output) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

    forwarder
        .on_call(
            peer,
            management_call_with_boot_snapshot(peer, 1, "callosum", "fed.effect_status"),
        )
        .await;

    assert_eq!(error_code(&output.recv().await.unwrap()), "fed_not_exposed");
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
    std::fs::remove_dir_all(dir).ok();
}
