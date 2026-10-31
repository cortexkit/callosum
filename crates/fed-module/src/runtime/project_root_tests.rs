use super::*;

#[tokio::test]
async fn configured_and_discovered_peer_routes_carry_no_project() {
    let mut harness = Harness::new(&[]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let peer = session.peer();
    let synthetic = synthetic_peer_from_registry(
        &session.shared, peer.public_key, &snapshot_registry_row(peer.public_key),
    );
    for candidate in [peer, &synthetic] {
        let calls = peer_bind_identity(candidate, session.link.admission.clone(), Arc::clone(&session.release_build))();
        let watches = watch_bind_identity(candidate, session.link.admission.clone(), Arc::clone(&session.release_build))();
        let shares = share_bind_identity(candidate, session.link.admission.clone())();
        for identity in [&calls, &watches, &shares] {
            let wire = serde_json::to_value(identity).unwrap();
            assert!(wire.get("project_root").is_none(), "peer route identity must carry no project: {wire}");
        }
        assert_eq!(calls.session, candidate.bind_identity.session);
        assert_eq!(calls.harness, stamped_peer_harness(candidate, session.link.admission.roster_entry().as_ref()));
        assert_eq!(watches.harness, calls.harness);
        assert_eq!(shares.harness, calls.harness);
        assert_eq!(watches.session, format!("{}{}", calls.session, crate::subscription::WATCH_ROUTE_SESSION_SUFFIX));
        assert_eq!(shares.session, format!("{}{}", calls.session, crate::subscription::SHARE_ROUTE_SESSION_SUFFIX));
    }
    harness.cleanup();
}
