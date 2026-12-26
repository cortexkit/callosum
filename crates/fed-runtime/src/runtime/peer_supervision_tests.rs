use super::*;

#[tokio::test]
async fn panicked_active_peer_is_reported_and_retired() {
    let mark = crate::rdv_control::install_test_logger();
    let (root, shared) = catalog_test_shared("peer-panic-supervision", vec![]);
    let registry = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    let peer = DeviceKeypair::generate().unwrap().public();
    let runtime = registry.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    let admission = Arc::clone(&runtime.admission);
    // Seed the row under the peer's real key, the key the retirement removes.
    shared
        .health
        .set_established_for_peer(peer, &runtime.peer.name, CarrierKind::Tcp, true);
    assert!(shared.health.peers.lock().unwrap().contains_key(&peer));
    shared.register_active_peer(&runtime.peer);
    let retired = registry.peers.lock().unwrap()[&peer].retired.clone();
    *registry.before_peer_run.lock().unwrap() = Some(Box::new(|| panic!("injected peer panic")));
    registry.spawn_peer_runtime(runtime);
    tokio::time::timeout(Duration::from_secs(30), retired.cancelled())
        .await
        .expect("panicked active peer must be retired");
    assert_eq!(registry.peer_count(), 0);
    assert!(!registry.router.pinned_keys().contains(&peer));
    assert!(!shared.health.peers.lock().unwrap().contains_key(&peer), "panicked peer health row must not stay stale");
    assert_eq!(active_registry_len(&shared), 0);
    assert!(matches!(admission.lock_state().gate, MutationGateState::Closed(_)));
    assert!(crate::rdv_control::test_records_since(mark).iter().any(|record| {
        record.level == tracing::Level::ERROR
            && record.message.contains(&peer.fingerprint())
            && record.message.contains("panicked")
            && record.message.contains("injected peer panic")
    }), "peer panic must be reported with its identity and cause");
    shared.shutdown.cancel();
    registry.await_peer_shutdown(Duration::from_secs(2)).await;
    drop((registry, shared, admission));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn startup_and_discovered_peers_are_joined_before_teardown_returns() {
    let (root, shared) = catalog_test_shared("peer-shutdown-join", vec![]);
    let registry = Arc::new(RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    ));
    let peer = DeviceKeypair::generate().unwrap().public();
    let runtime = registry.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    let admission = Arc::clone(&runtime.admission);
    let (entered, waiting) = oneshot::channel();
    let (release, released) = oneshot::channel();
    *registry.before_peer_retire.lock().unwrap() = Some(TestStageWait { entered, release: released });
    registry.spawn_peer_runtime(runtime);
    let other = DeviceKeypair::generate().unwrap().public();
    registry.start_discovered_peer(other, &snapshot_registry_row(other));
    assert_eq!(registry.peer_tasks.lock().unwrap().as_ref().unwrap().len(), 2);
    shared.shutdown.cancel();
    let joining = Arc::clone(&registry);
    let mut joined = tokio::spawn(async move { joining.await_peer_shutdown(Duration::from_secs(10)).await });
    tokio::time::timeout(Duration::from_secs(30), waiting).await.expect("startup peer did not reach the retirement barrier").unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut joined).await.is_err(),
        "teardown must await the startup and discovered peer owners");
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), joined).await.expect("peer teardown did not join its owners").unwrap();
    assert!(registry.peer_tasks.lock().unwrap().is_none());
    drop((registry, shared, admission));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn stuck_peer_shutdown_is_bounded_and_aborted() {
    let (root, shared) = catalog_test_shared("peer-shutdown-bound", vec![]);
    let registry = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    let (dropped, gone) = oneshot::channel::<()>();
    registry.peer_tasks.lock().unwrap().as_mut().unwrap().spawn(async move {
        let _dropped = dropped;
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    shared.shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(4), registry.await_peer_shutdown(Duration::from_secs(2)))
        .await.expect("stuck peer shutdown must have a bound");
    assert!(gone.await.is_err(), "timed-out peer must be aborted, not detached");
    drop((registry, shared));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn failed_old_owner_cannot_retire_its_replacement() {
    let (root, shared) = catalog_test_shared("peer-panic-replacement", vec![]);
    let registry = RendezvousRuntime::new(Arc::clone(&shared), AcceptRouter::new(Arc::clone(&shared.store)));
    let peer = DeviceKeypair::generate().unwrap().public();
    let old = registry.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    let new = registry.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    registry.retire_failed_peer(peer, &old.admission);
    assert_eq!(registry.peer_count(), 1);
    assert!(registry.router.pinned_keys().contains(&peer));
    assert!(Arc::ptr_eq(&registry.peers.lock().unwrap()[&peer].admission, &new.admission));
    shared.shutdown.cancel();
    drop((old, new, registry, shared));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn panicked_peer_aborts_its_compaction_worker() {
    let (root, shared) = catalog_test_shared("peer-panic-compaction", vec![]);
    let registry = RendezvousRuntime::new(Arc::clone(&shared), AcceptRouter::new(Arc::clone(&shared.store)));
    let peer = DeviceKeypair::generate().unwrap().public();
    let runtime = registry.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    let admission = Arc::clone(&runtime.admission);
    *admission.after_compaction_spawn.lock().unwrap() = Some(Box::new(|| panic!("panic after compaction spawn")));
    registry.spawn_peer_runtime(runtime);
    // Shutdown is deliberately not cancelled: it must be the peer owner's drop,
    // not process teardown, that releases the worker's admission reference.
    tokio::time::timeout(Duration::from_secs(30), async {
        while Arc::strong_count(&admission) != 1 {
            tokio::task::yield_now().await;
        }
    }).await.expect("panicked peer must abort its compaction worker");
    assert_eq!(registry.peer_count(), 0);
    assert!(!shared.shutdown.is_cancelled());
    shared.shutdown.cancel();
    registry.await_peer_shutdown(Duration::from_secs(2)).await;
    drop((registry, shared, admission));
    std::fs::remove_dir_all(root).unwrap();
}
