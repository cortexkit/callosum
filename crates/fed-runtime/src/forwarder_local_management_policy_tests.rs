use super::*;

#[tokio::test]
async fn deferred_access_tools_never_federate_whatever_the_exposure() {
    for name in [
        "federation_call_when_online",
        "federation_call_status",
        "federation_call_cancel",
    ] {
        for exposed in [false, true] {
            let mut profile = profile_with_expose("");
            if exposed {
                profile.peers[0].expose.push(ExposeEntry::Tool {
                    module: "callosum".into(),
                    tool: name.into(),
                });
            }
            let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: vec![],
                binary: false,
            }));
            let (store, dir) = temp_store("deferred-access");
            let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), store, 4);
            let mut inbound = call(1, "callosum", name);
            inbound.authority_snapshot.static_expose = profile.peers[0].expose.clone().into();
            fwd.on_call(&profile.peers[0], inbound).await;
            assert_eq!(
                error_code(&recv_frame(&mut rx, "local-only tool refusal").await),
                "fed_not_exposed"
            );
            assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
            std::fs::remove_dir_all(dir).ok();
        }
    }
}
