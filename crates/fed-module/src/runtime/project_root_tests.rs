use super::*;

#[tokio::test]
async fn configured_and_discovered_routes_use_the_store_directory() {
    let mut harness = Harness::new(&[]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let peer = session.peer();
    let directory = session.shared.store.data_dir();
    assert!(directory.is_absolute());
    assert_eq!(directory, std::fs::canonicalize(&harness.root).unwrap());
    let synthetic = synthetic_peer_from_registry(
        &session.shared, peer.public_key, &snapshot_registry_row(peer.public_key),
    );
    for candidate in [peer, &synthetic] {
        let calls = peer_bind_identity(candidate, session.link.admission.clone(), directory, Arc::clone(&session.release_build))();
        let watches = watch_bind_identity(candidate, session.link.admission.clone(), directory, Arc::clone(&session.release_build))();
        assert_eq!(calls.project_root, directory, "peer routes must use the store directory");
        assert_eq!(watches.project_root, directory);
        assert_eq!(calls.session, candidate.bind_identity.session);
        assert_eq!(calls.harness, stamped_peer_harness(candidate, session.link.admission.roster_entry().as_ref()));
        assert_eq!(watches.harness, calls.harness);
    }
    harness.cleanup();
}
